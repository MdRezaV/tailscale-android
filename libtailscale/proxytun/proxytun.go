// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Package proxytun implements a local TCP/IP stack that terminates the
// connections of the device and forwards them through a proxy.
//
// The packets of the device are handed to the stack with InjectPacket, and
// the packets that the stack generates in response are written back to the
// device with the WritePacket callback.
//
// It is used to route the traffic of the device through the proxy configured
// by the user, the same way a local proxy application does.
package proxytun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/types/logger"
)

// nicID is the ID of the network interface of the stack.
const nicID tcpip.NICID = 1

// maxInFlightConnectionAttempts is the maximum number of connections that
// are being established at the same time.
const maxInFlightConnectionAttempts = 2 * 1024

// Config is the configuration of a Stack.
type Config struct {
	// Logf is the logger of the stack.
	Logf logger.Logf

	// MTU is the MTU of the stack. It should be the MTU of the device.
	MTU uint32

	// Dial connects to the address of the connection that is being
	// forwarded. It is expected to connect through the proxy.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// WritePacket writes a packet to the device. It is called with the
	// packets that the stack generates in response to the packets that
	// were injected with InjectPacket.
	WritePacket func(pkt []byte) error
}

// Stack is a local TCP/IP stack that forwards the connections of the device
// through a proxy.
type Stack struct {
	logf    logger.Logf
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	write   func(pkt []byte) error
	ipstack *stack.Stack
	linkEP  *linkEndpoint

	mu     sync.Mutex
	closed bool

	// addrs is the number of connections that are open to each of the
	// addresses that were added to the interface.
	addrs map[netip.Addr]int

	// conns is the set of the connections that are being forwarded, so
	// that they can be closed when the stack is closed.
	conns map[net.Conn]struct{}

	// stats counts the connections that were forwarded.
	stats Stats
}

// Stats are the counters of a Stack.
type Stats struct {
	// Connections is the number of connections that were forwarded
	// through the proxy.
	Connections uint64

	// FailedConnections is the number of connections that could not be
	// forwarded through the proxy.
	FailedConnections uint64

	// ActiveConnections is the number of connections that are currently
	// forwarded.
	ActiveConnections int
}

// New returns a new stack.
func New(cfg Config) (*Stack, error) {
	if cfg.Dial == nil {
		return nil, errors.New("proxytun: no dialer")
	}
	if cfg.WritePacket == nil {
		return nil, errors.New("proxytun: no packet writer")
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if cfg.Logf == nil {
		cfg.Logf = logger.Discard
	}
	s := &Stack{
		logf:  cfg.Logf,
		dial:  cfg.Dial,
		write: cfg.WritePacket,
		addrs: map[netip.Addr]int{},
		conns: map[net.Conn]struct{}{},
	}
	opts := stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		// The UDP traffic is not forwarded: the proxies cannot carry it,
		// and the applications fall back to TCP.
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	}
	s.ipstack = stack.New(opts)
	s.linkEP = &linkEndpoint{mtu: cfg.MTU, write: cfg.WritePacket}
	if err := s.ipstack.CreateNIC(nicID, s.linkEP); err != nil {
		return nil, fmt.Errorf("proxytun: cannot create the NIC: %v", err)
	}
	// The destinations of the connections are the addresses of the
	// Internet, and they are not known in advance, so the NIC accepts the
	// packets for any address.
	s.ipstack.SetPromiscuousMode(nicID, true)
	// Everything that the stack sends goes back to the device.
	ipv4Subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 4)), tcpip.MaskFromBytes(make([]byte, 4)))
	if err != nil {
		return nil, fmt.Errorf("proxytun: cannot create the IPv4 subnet: %v", err)
	}
	ipv6Subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 16)), tcpip.MaskFromBytes(make([]byte, 16)))
	if err != nil {
		return nil, fmt.Errorf("proxytun: cannot create the IPv6 subnet: %v", err)
	}
	s.ipstack.SetRouteTable([]tcpip.Route{
		{Destination: ipv4Subnet, NIC: nicID},
		{Destination: ipv6Subnet, NIC: nicID},
	})
	fwd := tcp.NewForwarder(s.ipstack, tcp.DefaultReceiveBufferSize, maxInFlightConnectionAttempts, s.handleTCP)
	// The addresses of the destinations are not known in advance, so they
	// are added to the interface when a connection to them arrives.
	s.ipstack.SetTransportProtocolHandler(tcp.ProtocolNumber, func(tei stack.TransportEndpointID, pb *stack.PacketBuffer) bool {
		s.addAddress(addrFromTCPIP(tei.LocalAddress))
		return fwd.HandlePacket(tei, pb)
	})
	return s, nil
}

// addAddress adds an address to the interface of the stack, so that the
// connections to it are accepted.
func (s *Stack) addAddress(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if n := s.addrs[ip]; n > 0 {
		s.addrs[ip] = n + 1
		s.mu.Unlock()
		return
	}
	s.addrs[ip] = 1
	s.mu.Unlock()

	var addr tcpip.Address
	if ip.Is4() {
		addr = tcpip.AddrFrom4(ip.As4())
	} else {
		addr = tcpip.AddrFrom16(ip.As16())
	}
	pa := tcpip.ProtocolAddress{
		AddressWithPrefix: addr.WithPrefix(),
	}
	if ip.Is4() {
		pa.Protocol = ipv4.ProtocolNumber
	} else {
		pa.Protocol = ipv6.ProtocolNumber
	}
	s.ipstack.AddProtocolAddress(nicID, pa, stack.AddressProperties{})
}

// removeAddress removes an address from the interface of the stack, when the
// last connection to it is closed.
func (s *Stack) removeAddress(ip netip.Addr) {
	s.mu.Lock()
	if s.addrs[ip] > 1 {
		s.addrs[ip]--
		s.mu.Unlock()
		return
	}
	delete(s.addrs, ip)
	s.mu.Unlock()

	var addr tcpip.Address
	if ip.Is4() {
		addr = tcpip.AddrFrom4(ip.As4())
	} else {
		addr = tcpip.AddrFrom16(ip.As16())
	}
	pa := tcpip.ProtocolAddress{
		AddressWithPrefix: addr.WithPrefix(),
	}
	if ip.Is4() {
		pa.Protocol = ipv4.ProtocolNumber
	} else {
		pa.Protocol = ipv6.ProtocolNumber
	}
	s.ipstack.RemoveAddress(nicID, addr)
}

// InjectPacket hands a packet read from the device to the stack.
func (s *Stack) InjectPacket(pkt []byte, isIPv6 bool) {
	proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
	if isIPv6 {
		proto = ipv6.ProtocolNumber
	}
	s.linkEP.inject(pkt, proto)
}

// Close closes the stack and the connections that it is forwarding.
func (s *Stack) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	conns := s.conns
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	for c := range conns {
		c.Close()
	}
	s.linkEP.Close()
}

// trackConn remembers a connection, so that it can be closed with the stack.
func (s *Stack) trackConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		c.Close()
		return
	}
	s.conns[c] = struct{}{}
	s.stats.ActiveConnections++
}

// untrackConn forgets a connection.
func (s *Stack) untrackConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
	s.stats.ActiveConnections--
}

// Stats returns the counters of the stack.
func (s *Stack) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// handleTCP forwards a connection of the device through the proxy.
func (s *Stack) handleTCP(r *tcp.ForwarderRequest) {
	tei := r.ID()
	dst := netip.AddrPortFrom(addrFromTCPIP(tei.LocalAddress), tei.LocalPort)

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		s.logf("proxytun: cannot create the endpoint for %v: %v", dst, terr)
		r.Complete(true) // send a RST
		return
	}
	// Complete the handshake of the client. The connection is established
	// asynchronously, the reads and the writes of the connection block
	// until it is.
	r.Complete(false)
	client := gonet.NewTCPConn(&wq, ep)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	backend, err := s.dial(ctx, "tcp", dst.String())
	if err != nil {
		s.mu.Lock()
		s.stats.FailedConnections++
		s.mu.Unlock()
		s.logf("proxytun: cannot connect to %v through the proxy: %v", dst, err)
		client.Close()
		return
	}
	s.mu.Lock()
	s.stats.Connections++
	s.mu.Unlock()
	s.trackConn(backend)
	defer func() {
		s.untrackConn(backend)
		backend.Close()
		s.removeAddress(dst.Addr())
	}()

	// Copy the data in both directions.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		io.Copy(backend, client)
		if c, ok := backend.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		} else {
			backend.Close()
		}
	}()
	io.Copy(client, backend)
	client.Close()
	wg.Wait()
}

// addrFromTCPIP converts a gVisor address into a netip address.
func addrFromTCPIP(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// linkEndpoint is the gVisor link endpoint of the stack. The packets that
// the stack writes are sent back to the device.
type linkEndpoint struct {
	mu         sync.Mutex
	dispatcher stack.NetworkDispatcher
	mtu        uint32
	write      func(pkt []byte) error
}

var _ stack.LinkEndpoint = (*linkEndpoint)(nil)

// Attach implements stack.LinkEndpoint.
func (ep *linkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.dispatcher = dispatcher
}

// IsAttached implements stack.LinkEndpoint.
func (ep *linkEndpoint) IsAttached() bool {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	return ep.dispatcher != nil
}

// Close implements stack.LinkEndpoint.
func (ep *linkEndpoint) Close() {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.dispatcher = nil
}

// inject delivers a packet to the stack.
func (ep *linkEndpoint) inject(pkt []byte, proto tcpip.NetworkProtocolNumber) {
	ep.mu.Lock()
	d := ep.dispatcher
	ep.mu.Unlock()
	if d == nil {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	pb.NetworkProtocolNumber = proto
	d.DeliverNetworkPacket(proto, pb)
	pb.DecRef()
}

// WritePackets implements stack.LinkEndpoint. It sends the packets back to
// the device.
func (ep *linkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		view := pkt.ToView()
		raw := view.AsSlice()
		err := ep.write(raw)
		view.Release()
		if err != nil {
			if n == 0 {
				return 0, &tcpip.ErrNoBufferSpace{}
			}
			break
		}
		n++
	}
	return n, nil
}

// MTU implements stack.LinkEndpoint.
func (ep *linkEndpoint) MTU() uint32 {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	return ep.mtu
}

// SetMTU implements stack.LinkEndpoint.
func (ep *linkEndpoint) SetMTU(mtu uint32) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.mtu = mtu
}

// MaxHeaderLength implements stack.LinkEndpoint.
func (ep *linkEndpoint) MaxHeaderLength() uint16 { return 0 }

// LinkAddress implements stack.LinkEndpoint.
func (ep *linkEndpoint) LinkAddress() tcpip.LinkAddress { return "" }

// SetLinkAddress implements stack.LinkEndpoint.
func (ep *linkEndpoint) SetLinkAddress(tcpip.LinkAddress) {}

// Capabilities implements stack.LinkEndpoint.
func (ep *linkEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

// Wait implements stack.LinkEndpoint.
func (ep *linkEndpoint) Wait() {}

// ARPHardwareType implements stack.LinkEndpoint.
func (ep *linkEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.
func (ep *linkEndpoint) AddHeader(*stack.PacketBuffer) {}

// ParseHeader implements stack.LinkEndpoint.
func (ep *linkEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

// SetOnCloseAction implements stack.LinkEndpoint.
func (ep *linkEndpoint) SetOnCloseAction(func()) {}
