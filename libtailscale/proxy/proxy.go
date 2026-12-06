// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Package proxy implements the support for the user-configurable proxy.
//
// The app's connections are made through a local bridge that forwards them
// to the user-configured proxy. The bridge exists because upstream only
// supports HTTP proxies for some of its connections (the DERP ones), while
// the user may want to use a SOCKS5 proxy, and because the connection to the
// proxy itself must be made outside of the Tailscale tunnel.
package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	xproxy "golang.org/x/net/proxy"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/types/logger"
)

// The supported proxy types.
const (
	// TypeSOCKS5 is a SOCKS5 proxy (RFC 1928), optionally using
	// username/password authentication (RFC 1929).
	TypeSOCKS5 = "socks5"

	// TypeHTTP is an HTTP proxy, used with the CONNECT method.
	TypeHTTP = "http"
)

// Dialer is used to connect to the proxy itself. It is implemented by
// [netns.Dialer] and by [net.Dialer].
type Dialer interface {
	Dial(network, address string) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Target describes an upstream proxy.
type Target struct {
	// Type is the type of the proxy: either TypeSOCKS5 or TypeHTTP.
	Type string

	// Address is the "host:port" address of the proxy.
	Address string

	// Username is the optional username used to authenticate with the
	// proxy.
	Username string

	// Password is the optional password used to authenticate with the
	// proxy.
	Password string
}

// Dial connects to addr through the proxy, using forward to connect to the
// proxy itself.
func (t *Target) Dial(ctx context.Context, forward Dialer, network, addr string) (net.Conn, error) {
	switch t.Type {
	case TypeSOCKS5:
		return t.dialSOCKS5(ctx, forward, network, addr)
	case TypeHTTP:
		return t.dialHTTP(ctx, forward, network, addr)
	}
	return nil, fmt.Errorf("unsupported proxy type %q", t.Type)
}

// dialSOCKS5 connects to addr through a SOCKS5 proxy.
func (t *Target) dialSOCKS5(ctx context.Context, forward Dialer, network, addr string) (net.Conn, error) {
	var auth *xproxy.Auth
	if t.Username != "" {
		auth = &xproxy.Auth{User: t.Username, Password: t.Password}
	}
	d, err := xproxy.SOCKS5("tcp", t.Address, auth, forward)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	return d.Dial(network, addr)
}

// dialHTTP connects to addr through an HTTP proxy, using the CONNECT
// method.
func (t *Target) dialHTTP(ctx context.Context, forward Dialer, network, addr string) (net.Conn, error) {
	conn, err := forward.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if t.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(t.Username + ":" + t.Password))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy %s: CONNECT %s: %s", t.Address, addr, resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn is a net.Conn that reads from a buffered reader before
// reading from the underlying connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// Bridge is a local HTTP proxy that forwards the connections it accepts
// through an upstream proxy.
//
// It listens on the loopback interface, so that it can be used by the
// components that only support HTTP proxies.
type Bridge struct {
	logf   logger.Logf
	netMon *netmon.Monitor

	// addr is the "127.0.0.1:port" address the bridge listens on.
	addr string

	mu     sync.Mutex
	target *Target
	conns  map[net.Conn]struct{}

	// forwardDialer dials the upstream proxy outside of the Tailscale
	// tunnel.
	forwardDialer Dialer
}

// NewBridge starts a local proxy bridge listening on the loopback
// interface.
func NewBridge(logf logger.Logf, netMon *netmon.Monitor) (*Bridge, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &Bridge{
		logf:   logf,
		netMon: netMon,
		addr:   ln.Addr().String(),
		conns:  map[net.Conn]struct{}{},
	}
	go b.serve(ln)
	return b, nil
}

// Addr returns the address the bridge listens on.
func (b *Bridge) Addr() string {
	return b.addr
}

// serve accepts the connections to the bridge until the listener is closed.
func (b *Bridge) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			b.logf("proxy: accept error: %v", err)
			continue
		}
		go b.handleConn(c)
	}
}

// SetTarget sets the upstream proxy used by the bridge. The connections
// currently using the previous target are closed.
func (b *Bridge) SetTarget(t *Target) {
	b.mu.Lock()
	b.target = t
	conns := b.conns
	b.conns = map[net.Conn]struct{}{}
	b.mu.Unlock()
	for c := range conns {
		c.Close()
	}
}

// Target returns the current upstream proxy, or nil if the proxy is
// disabled.
func (b *Bridge) Target() *Target {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.target
}

// forward returns the dialer used to connect to the upstream proxy. It
// dials outside of the Tailscale tunnel, and on Android it protects the
// socket from the VPN.
func (b *Bridge) forward() Dialer {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.forwardDialer == nil {
		b.forwardDialer = netns.NewDialer(b.logf, b.netMon)
	}
	return b.forwardDialer
}

// trackConn remembers a connection so that it can be closed when the
// upstream proxy changes.
func (b *Bridge) trackConn(c net.Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.conns[c] = struct{}{}
}

// untrackConn forgets a connection.
func (b *Bridge) untrackConn(c net.Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.conns, c)
}

// handleConn handles a single connection to the bridge. It expects a
// CONNECT request and tunnels the connection through the upstream proxy.
func (b *Bridge) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		b.logf("proxy: unable to read the request: %v", err)
		return
	}
	if req.Method != http.MethodConnect {
		b.writeError(c, http.StatusMethodNotAllowed, "only the CONNECT method is supported")
		return
	}
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if target == "" {
		b.writeError(c, http.StatusBadRequest, "no target address")
		return
	}
	t := b.Target()
	if t == nil {
		b.writeError(c, http.StatusServiceUnavailable, "no proxy is configured")
		return
	}
	upstream, err := t.Dial(context.Background(), b.forward(), "tcp", target)
	if err != nil {
		b.logf("proxy: unable to connect to %q through the proxy: %v", target, err)
		b.writeError(c, http.StatusBadGateway, err.Error())
		return
	}
	defer upstream.Close()

	b.trackConn(c)
	defer b.untrackConn(c)

	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(upstream, br)
		upstream.Close()
	}()
	io.Copy(c, upstream)
	c.Close()
	<-done
}

// writeError writes an HTTP error response to c.
func (b *Bridge) writeError(c net.Conn, code int, msg string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nContent-Type: text/plain\r\n\r\n%s",
		code, http.StatusText(code), len(msg), msg)
}
