// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package proxytun

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// TestStackForward checks that the stack terminates the connections of the
// device and forwards them through the proxy.
func TestStackForward(t *testing.T) {
	dialed := make(chan string, 1)
	var mu sync.Mutex
	var out [][]byte

	s, err := New(Config{
		Logf: t.Logf,
		MTU:  1280,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case dialed <- addr:
			default:
			}
			// Keep the connection open until the test is done.
			<-ctx.Done()
			return nil, ctx.Err()
		},
		WritePacket: func(pkt []byte) error {
			mu.Lock()
			defer mu.Unlock()
			out = append(out, append([]byte(nil), pkt...))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	src := netip.MustParseAddrPort("100.64.1.2:40000")
	dst := netip.MustParseAddrPort("1.2.3.4:80")
	s.InjectPacket(buildSYN(src, dst), false)

	// The stack must answer the client with a SYN-ACK.
	synAck := waitForPacket(t, &mu, &out, src, dst)
	tcpHdr := header.TCP(synAck[header.IPv4MinimumSize:])
	// The client sequence number is the one of the SYN, plus one.
	ack := buildACK(src, dst, 2, tcpHdr.SequenceNumber()+1)
	s.InjectPacket(ack, false)

	// The stack must connect to the destination through the proxy.
	select {
	case addr := <-dialed:
		if addr != dst.String() {
			t.Errorf("the stack dialed %q, want %q", addr, dst.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stack did not connect to the destination")
	}
}

// waitForPacket waits for a packet from the stack that answers the
// connection to src, and returns it.
func waitForPacket(t *testing.T, mu *sync.Mutex, out *[][]byte, src, dst netip.AddrPort) []byte {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		pkts := *out
		*out = nil
		mu.Unlock()
		for _, pkt := range pkts {
			if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize {
				continue
			}
			ip := header.IPv4(pkt[:header.IPv4MinimumSize])
			if ip.DestinationAddress() != tcpip.AddrFrom4(src.Addr().As4()) {
				continue
			}
			if ip.SourceAddress() != tcpip.AddrFrom4(dst.Addr().As4()) {
				t.Errorf("the answer comes from %v, want %v", ip.SourceAddress(), dst.Addr())
			}
			tcpHdr := header.TCP(pkt[header.IPv4MinimumSize:])
			flags := tcpHdr.Flags()
			if flags&header.TCPFlagSyn == 0 || flags&header.TCPFlagAck == 0 {
				continue
			}
			if tcpHdr.DestinationPort() != src.Port() {
				t.Errorf("the answer is for the port %v, want %v", tcpHdr.DestinationPort(), src.Port())
			}
			return pkt
		}
		if time.Now().After(deadline) {
			t.Fatal("the stack did not answer the client")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// buildSYN returns a TCP SYN packet.
func buildSYN(src, dst netip.AddrPort) []byte {
	const tcpLen = header.TCPMinimumSize
	buf := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(buf[:header.IPv4MinimumSize])
	ip.SetHeaderLength(header.IPv4MinimumSize)
	ip.SetTotalLength(uint16(len(buf)))
	buf[9] = uint8(header.TCPProtocolNumber) // the protocol field of the IPv4 header
	ip.SetTTL(64)
	ip.SetSourceAddress(tcpip.AddrFrom4(src.Addr().As4()))
	ip.SetDestinationAddress(tcpip.AddrFrom4(dst.Addr().As4()))
	ip.SetChecksum(^ip.CalculateChecksum())

	tcpHdr := header.TCP(buf[header.IPv4MinimumSize:])
	tcpHdr.SetSourcePort(src.Port())
	tcpHdr.SetDestinationPort(dst.Port())
	tcpHdr.SetSequenceNumber(1)
	tcpHdr.SetDataOffset(tcpLen)
	tcpHdr.SetFlags(uint8(header.TCPFlagSyn))
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(tcpLen))
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	return buf
}

// buildACK returns a TCP ACK packet.
func buildACK(src, dst netip.AddrPort, seq, ack uint32) []byte {
	const tcpLen = header.TCPMinimumSize
	buf := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(buf[:header.IPv4MinimumSize])
	ip.SetHeaderLength(header.IPv4MinimumSize)
	ip.SetTotalLength(uint16(len(buf)))
	buf[9] = uint8(header.TCPProtocolNumber) // the protocol field of the IPv4 header
	ip.SetTTL(64)
	ip.SetSourceAddress(tcpip.AddrFrom4(src.Addr().As4()))
	ip.SetDestinationAddress(tcpip.AddrFrom4(dst.Addr().As4()))
	ip.SetChecksum(^ip.CalculateChecksum())

	tcpHdr := header.TCP(buf[header.IPv4MinimumSize:])
	tcpHdr.SetSourcePort(src.Port())
	tcpHdr.SetDestinationPort(dst.Port())
	tcpHdr.SetSequenceNumber(seq)
	tcpHdr.SetAckNumber(ack)
	tcpHdr.SetDataOffset(tcpLen)
	tcpHdr.SetFlags(uint8(header.TCPFlagAck))
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(tcpLen))
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	return buf
}

// TestStackForwardIPv6 checks that the IPv6 packets of the device are
// handled with the IPv6 protocol, and not with the IPv4 one.
func TestStackForwardIPv6(t *testing.T) {
	dialed := make(chan string, 1)
	var mu sync.Mutex
	var out [][]byte

	s, err := New(Config{
		Logf: t.Logf,
		MTU:  1280,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case dialed <- addr:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
		WritePacket: func(pkt []byte) error {
			mu.Lock()
			defer mu.Unlock()
			out = append(out, append([]byte(nil), pkt...))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	src := netip.MustParseAddrPort("[fd7a:115c:a1e0::2]:40000")
	dst := netip.MustParseAddrPort("[2606:4700:4700::1111]:80")
	s.InjectPacket(buildSYN6(src, dst), true)

	// The stack must answer the client with a SYN-ACK, over IPv6.
	synAck := waitForPacket6(t, &mu, &out, src, dst)
	tcpHdr := header.TCP(synAck[header.IPv6MinimumSize:])
	ack := buildACK6(src, dst, 2, tcpHdr.SequenceNumber()+1)
	s.InjectPacket(ack, true)

	select {
	case addr := <-dialed:
		if addr != dst.String() {
			t.Errorf("the stack dialed %q, want %q", addr, dst.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stack did not connect to the destination")
	}
}

// waitForPacket6 waits for a packet from the stack that answers the
// connection to src, and returns it.
func waitForPacket6(t *testing.T, mu *sync.Mutex, out *[][]byte, src, dst netip.AddrPort) []byte {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		pkts := *out
		*out = nil
		mu.Unlock()
		for _, pkt := range pkts {
			if len(pkt) < header.IPv6MinimumSize+header.TCPMinimumSize {
				continue
			}
			ip := header.IPv6(pkt[:header.IPv6MinimumSize])
			if ip.DestinationAddress() != tcpip.AddrFrom16(src.Addr().As16()) {
				continue
			}
			if ip.SourceAddress() != tcpip.AddrFrom16(dst.Addr().As16()) {
				t.Errorf("the answer comes from %v, want %v", ip.SourceAddress(), dst.Addr())
			}
			tcpHdr := header.TCP(pkt[header.IPv6MinimumSize:])
			flags := tcpHdr.Flags()
			if flags&header.TCPFlagSyn == 0 || flags&header.TCPFlagAck == 0 {
				continue
			}
			return pkt
		}
		if time.Now().After(deadline) {
			t.Fatal("the stack did not answer the client")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// buildSYN6 returns an IPv6 TCP SYN packet.
func buildSYN6(src, dst netip.AddrPort) []byte {
	const tcpLen = header.TCPMinimumSize
	buf := make([]byte, header.IPv6MinimumSize+tcpLen)
	ip := header.IPv6(buf[:header.IPv6MinimumSize])
	buf[0] = header.IPv6Version << 4 // the version field of the IPv6 header
	ip.SetPayloadLength(uint16(tcpLen))
	ip.SetNextHeader(uint8(header.TCPProtocolNumber))
	ip.SetHopLimit(64)
	ip.SetSourceAddress(tcpip.AddrFrom16(src.Addr().As16()))
	ip.SetDestinationAddress(tcpip.AddrFrom16(dst.Addr().As16()))

	tcpHdr := header.TCP(buf[header.IPv6MinimumSize:])
	tcpHdr.SetSourcePort(src.Port())
	tcpHdr.SetDestinationPort(dst.Port())
	tcpHdr.SetSequenceNumber(1)
	tcpHdr.SetDataOffset(tcpLen)
	tcpHdr.SetFlags(uint8(header.TCPFlagSyn))
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(tcpLen))
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	return buf
}

// buildACK6 returns an IPv6 TCP ACK packet.
func buildACK6(src, dst netip.AddrPort, seq, ack uint32) []byte {
	const tcpLen = header.TCPMinimumSize
	buf := make([]byte, header.IPv6MinimumSize+tcpLen)
	ip := header.IPv6(buf[:header.IPv6MinimumSize])
	buf[0] = header.IPv6Version << 4 // the version field of the IPv6 header
	ip.SetPayloadLength(uint16(tcpLen))
	ip.SetNextHeader(uint8(header.TCPProtocolNumber))
	ip.SetHopLimit(64)
	ip.SetSourceAddress(tcpip.AddrFrom16(src.Addr().As16()))
	ip.SetDestinationAddress(tcpip.AddrFrom16(dst.Addr().As16()))

	tcpHdr := header.TCP(buf[header.IPv6MinimumSize:])
	tcpHdr.SetSourcePort(src.Port())
	tcpHdr.SetDestinationPort(dst.Port())
	tcpHdr.SetSequenceNumber(seq)
	tcpHdr.SetAckNumber(ack)
	tcpHdr.SetDataOffset(tcpLen)
	tcpHdr.SetFlags(uint8(header.TCPFlagAck))
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(tcpLen))
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	return buf
}
