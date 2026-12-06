// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// echoServer starts a server that echoes back everything it receives. It
// returns the address of the server.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("unable to listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// fakeProxy is a fake proxy server, used to check that the bridge forwards
// the connections to the proxy.
type fakeProxy struct {
	ln       net.Listener
	username string
	password string

	// gotUser holds the username used by the last client.
	gotUser atomic.Value
}

// startFakeProxy starts a fake proxy of the given type, optionally
// requiring the given credentials.
func startFakeProxy(t *testing.T, typ, username, password string) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("unable to listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &fakeProxy{ln: ln, username: username, password: password}
	go p.serve(typ)
	return p
}

func (p *fakeProxy) addr() string { return p.ln.Addr().String() }

func (p *fakeProxy) serve(typ string) {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			switch typ {
			case TypeHTTP:
				p.serveHTTP(c)
			case TypeSOCKS5:
				p.serveSOCKS5(c)
			}
		}()
	}
}

// serveHTTP implements the CONNECT method of an HTTP proxy.
func (p *fakeProxy) serveHTTP(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	user, pass, _ := parseBasicAuth(req.Header.Get("Proxy-Authorization"))
	p.gotUser.Store(user)
	if p.username != "" && (user != p.username || pass != p.password) {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return
	}
	up, err := net.Dial("tcp", req.Host)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() {
		io.Copy(up, br)
		up.Close()
	}()
	io.Copy(c, up)
}

// serveSOCKS5 implements a SOCKS5 proxy supporting the CONNECT command,
// with optional username/password authentication.
func (p *fakeProxy) serveSOCKS5(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	ver, err := br.ReadByte()
	if err != nil || ver != 5 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	if _, err := io.ReadFull(br, make([]byte, nMethods)); err != nil {
		return
	}
	if p.username != "" {
		// Username/password authentication, RFC 1929.
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return
		}
		authVer, err := br.ReadByte()
		if err != nil || authVer != 1 {
			return
		}
		user, err := readSizedString(br)
		if err != nil {
			return
		}
		pass, err := readSizedString(br)
		if err != nil {
			return
		}
		p.gotUser.Store(user)
		if user != p.username || pass != p.password {
			c.Write([]byte{1, 1})
			return
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return
		}
	} else {
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 5 || hdr[1] != 1 {
		return
	}
	var host string
	switch hdr[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3:
		name, err := readSizedString(br)
		if err != nil {
			return
		}
		host = name
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1])))
	up, err := net.Dial("tcp", target)
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	go func() {
		io.Copy(up, br)
		up.Close()
	}()
	io.Copy(c, up)
}

// readSizedString reads a length-prefixed string.
func readSizedString(br *bufio.Reader) (string, error) {
	n, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return "", err
	}
	return string(b), nil
}

// parseBasicAuth parses a "Basic base64(user:password)" header value.
func parseBasicAuth(v string) (user, pass string, ok bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(v, prefix) {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(b), ":")
	return user, pass, ok
}

// TestBridge checks that the bridge forwards the connections to the upstream
// proxy, for all the supported proxy types and with and without
// authentication.
func TestBridge(t *testing.T) {
	for _, typ := range []string{TypeHTTP, TypeSOCKS5} {
		for _, useAuth := range []bool{false, true} {
			name := typ
			if useAuth {
				name += "-auth"
			}
			t.Run(name, func(t *testing.T) {
				echo := echoServer(t)
				username, password := "", ""
				if useAuth {
					username, password = "user", "pass"
				}
				up := startFakeProxy(t, typ, username, password)

				bridge, err := NewBridge(logger.Discard, netmon.NewStatic())
				if err != nil {
					t.Fatalf("NewBridge: %v", err)
				}
				bridge.SetTarget(&Target{
					Type:     typ,
					Address:  up.addr(),
					Username: username,
					Password: password,
				})

				// Connect to the bridge the same way the DERP client
				// does, and check that the data is echoed back.
				c, err := net.Dial("tcp", bridge.Addr())
				if err != nil {
					t.Fatalf("unable to connect to the bridge: %v", err)
				}
				defer c.Close()
				fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo)
				br := bufio.NewReader(c)
				resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
				if err != nil {
					t.Fatalf("unable to read the response: %v", err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("unexpected response status: %v", resp.Status)
				}
				const msg = "hello proxy"
				if _, err := io.WriteString(c, msg); err != nil {
					t.Fatalf("unable to write: %v", err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(br, got); err != nil {
					t.Fatalf("unable to read: %v", err)
				}
				if string(got) != msg {
					t.Errorf("got %q, want %q", got, msg)
				}
				if useAuth {
					if u, _ := up.gotUser.Load().(string); u != username {
						t.Errorf("the proxy got the user %q, want %q", u, username)
					}
				}
			})
		}
	}
}

// TestBridgeNoTarget checks that the bridge rejects the connections when no
// proxy is configured.
func TestBridgeNoTarget(t *testing.T) {
	bridge, err := NewBridge(logger.Discard, netmon.NewStatic())
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	c, err := net.Dial("tcp", bridge.Addr())
	if err != nil {
		t.Fatalf("unable to connect to the bridge: %v", err)
	}
	defer c.Close()
	io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("unable to read the response: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("got the status %v, want %v", resp.Status, http.StatusServiceUnavailable)
	}
}

// TestTargetDial checks that the target can be dialed directly, without the
// bridge.
func TestTargetDial(t *testing.T) {
	echo := echoServer(t)
	up := startFakeProxy(t, TypeHTTP, "", "")
	target := &Target{Type: TypeHTTP, Address: up.addr()}
	c, err := target.Dial(t.Context(), &net.Dialer{}, "tcp", echo)
	if err != nil {
		t.Fatalf("unable to dial through the proxy: %v", err)
	}
	defer c.Close()
	const msg = "hello target"
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("unable to write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("unable to read: %v", err)
	}
	if string(got) != msg {
		t.Errorf("got %q, want %q", got, msg)
	}
}
