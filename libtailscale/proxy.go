// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"tailscale.com/envknob"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tshttpproxy"
	"tailscale.com/types/logger"

	"github.com/tailscale/tailscale-android/libtailscale/proxy"
)

// The proxy types supported by the user-configurable proxy.
const (
	// ProxyTypeSOCKS5 is a SOCKS5 proxy (RFC 1928), optionally using
	// username/password authentication (RFC 1929).
	ProxyTypeSOCKS5 = proxy.TypeSOCKS5

	// ProxyTypeHTTP is an HTTP proxy, used with the CONNECT method.
	ProxyTypeHTTP = proxy.TypeHTTP
)

// proxyConfigKey is the key in the encrypted state store where the user's
// proxy configuration is persisted.
const proxyConfigKey = "proxyconfig"

// alwaysDERPKnob is the environment variable used to disable the direct UDP
// connections, forcing all the peer traffic to be relayed over DERP. It is
// used to route the Tailscale traffic through the proxy, as the DERP
// connections are themselves made through the proxy.
const alwaysDERPKnob = "TS_DEBUG_ALWAYS_USE_DERP"

// ProxyConfig is the user-configurable proxy configuration.
//
// It is persisted in the encrypted state store and is exposed to the Android
// app via the "proxy-settings" localapi endpoint.
type ProxyConfig struct {
	// Type is the type of the proxy: either ProxyTypeSOCKS5 or
	// ProxyTypeHTTP.
	Type string `json:"type"`

	// Host is the hostname or IP address of the proxy.
	Host string `json:"host"`

	// Port is the TCP port of the proxy.
	Port int `json:"port"`

	// Username is the optional username used to authenticate with the
	// proxy.
	Username string `json:"username"`

	// Password is the optional password used to authenticate with the
	// proxy.
	Password string `json:"password"`

	// Enabled reports whether the proxy is enabled. When it is disabled,
	// all the connections are made directly, as they are today.
	Enabled bool `json:"enabled"`

	// RouteTailscaleTraffic reports whether the traffic carried by the
	// Tailscale tunnel should also be routed through the proxy.
	//
	// The peer traffic is carried over UDP, which neither the HTTP nor
	// the SOCKS5 proxies can carry, so it is instead relayed over DERP,
	// whose connection is itself made through the proxy.
	RouteTailscaleTraffic bool `json:"routeTailscaleTraffic"`
}

// address returns the "host:port" address of the proxy.
func (c ProxyConfig) address() string {
	return net.JoinHostPort(c.Host, fmt.Sprint(c.Port))
}

// validate reports whether the configuration is usable.
func (c ProxyConfig) validate() error {
	switch c.Type {
	case ProxyTypeSOCKS5, ProxyTypeHTTP:
	default:
		return fmt.Errorf("unsupported proxy type %q", c.Type)
	}
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Host) == "" {
		return errors.New("the proxy host is required")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return fmt.Errorf("invalid proxy port %d", c.Port)
	}
	return nil
}

// proxyManager owns the user's proxy configuration and applies it to the
// connections made by the app.
type proxyManager struct {
	logf   logger.Logf
	netMon *netmon.Monitor
	store  *stateStore

	// rebind is called after the configuration changes, so that the new
	// connections are made using the new configuration. It is nil until
	// the backend has been created.
	rebind func()

	mu     sync.Mutex
	cfg    ProxyConfig
	bridge *proxy.Bridge

	// netnsDialer dials outside of the Tailscale tunnel. On Android it
	// also protects the socket from the VPN and binds it to the current
	// network.
	netnsDialer netns.Dialer
}

// proxyManagerPtr is the proxy manager of the running app, if any. It is
// used by the localapi handler.
var proxyManagerPtr atomic.Pointer[proxyManager]

// newProxyManager returns a new proxy manager, restoring the persisted proxy
// configuration and applying it.
func newProxyManager(logf logger.Logf, netMon *netmon.Monitor, store *stateStore) (*proxyManager, error) {
	bridge, err := proxy.NewBridge(logf, netMon)
	if err != nil {
		return nil, fmt.Errorf("unable to start the local proxy bridge: %w", err)
	}
	m := &proxyManager{
		logf:        logf,
		netMon:      netMon,
		store:       store,
		bridge:      bridge,
		netnsDialer: netns.NewDialer(logf, netMon),
	}
	m.cfg = m.load()
	proxyManagerPtr.Store(m)
	if err := tshttpproxy.SetProxyFunc(m.proxyFunc); err != nil {
		logf("proxy: unable to install the proxy function: %v", err)
	}
	m.apply()
	return m, nil
}

// load returns the persisted proxy configuration, or the default
// configuration if none is stored.
func (m *proxyManager) load() ProxyConfig {
	cfg := ProxyConfig{Type: ProxyTypeHTTP}
	data, err := m.store.read(proxyConfigKey)
	if err != nil {
		m.logf("proxy: unable to read the stored proxy configuration: %v", err)
		return cfg
	}
	if data == nil {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		m.logf("proxy: unable to parse the stored proxy configuration: %v", err)
		return ProxyConfig{Type: ProxyTypeHTTP}
	}
	if cfg.Type == "" {
		cfg.Type = ProxyTypeHTTP
	}
	return cfg
}

// current returns the current proxy configuration.
func (m *proxyManager) current() ProxyConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// target returns the upstream proxy to use, or nil if the proxy is disabled
// or misconfigured.
func (m *proxyManager) target() *proxy.Target {
	cfg := m.current()
	if !cfg.Enabled {
		return nil
	}
	if err := cfg.validate(); err != nil {
		return nil
	}
	return &proxy.Target{
		Type:     cfg.Type,
		Address:  cfg.address(),
		Username: cfg.Username,
		Password: cfg.Password,
	}
}

// set validates, persists and applies the given proxy configuration.
func (m *proxyManager) set(cfg ProxyConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := m.store.write(proxyConfigKey, data); err != nil {
		return fmt.Errorf("unable to store the proxy configuration: %w", err)
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	m.apply()
	return nil
}

// apply applies the current configuration to the running app.
func (m *proxyManager) apply() {
	m.bridge.SetTarget(m.target())

	// Routing the Tailscale traffic through the proxy is done by relaying
	// all the peer traffic over DERP, whose connection is made through
	// the proxy.
	cfg := m.current()
	setAlwaysDERP(cfg.Enabled && cfg.RouteTailscaleTraffic)

	if m.rebind != nil {
		m.rebind()
	}
}

// setRebind sets the function used to re-establish the app's connections
// after the proxy configuration changed.
func (m *proxyManager) setRebind(f func()) {
	m.rebind = f
}

// proxyFunc is the httpproxy function used by the app's HTTP clients, such
// as the one used to talk to the control plane. It returns the address of
// the local proxy bridge, which forwards the connections through the
// user-configured proxy.
func (m *proxyManager) proxyFunc(req *url.URL) (*url.URL, error) {
	if m.target() == nil {
		return nil, nil
	}
	return &url.URL{Scheme: "http", Host: m.bridge.Addr()}, nil
}

// systemDial is the dialer used for the connections that must not be routed
// through the Tailscale tunnel, such as the connections to the control
// plane.
func (m *proxyManager) systemDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if isLoopbackAddr(addr) {
		// The local proxy bridge is reached over the loopback interface.
		// Binding such a socket to the current network would fail, so
		// dial it directly.
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	cfg := m.current()
	if t := m.target(); t != nil && cfg.RouteTailscaleTraffic && t.Address != addr {
		// The user asked for the traffic to be routed through the proxy.
		return t.Dial(ctx, m.netnsDialer, network, addr)
	}
	return m.netnsDialer.DialContext(ctx, network, addr)
}

// setAlwaysDERP enables or disables the use of the direct UDP connections,
// forcing all the peer traffic to be relayed over DERP.
func setAlwaysDERP(on bool) {
	if envknob.Bool(alwaysDERPKnob) == on {
		return
	}
	if on {
		envknob.Setenv(alwaysDERPKnob, "true")
	} else {
		envknob.Setenv(alwaysDERPKnob, "false")
	}
}

// isLoopbackAddr reports whether addr refers to the loopback interface.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func init() {
	localapi.Register("proxy-settings", serveProxySettings)
}

// serveProxySettings serves the "proxy-settings" localapi endpoint, which
// returns and updates the user's proxy configuration.
func serveProxySettings(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	m := proxyManagerPtr.Load()
	if m == nil {
		http.Error(w, "the proxy is not available", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeProxyConfig(w, m.current())
	case http.MethodPost, http.MethodPut:
		var cfg ProxyConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, fmt.Sprintf("unable to parse the proxy configuration: %v", err), http.StatusBadRequest)
			return
		}
		if err := m.set(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("proxy: updated the proxy configuration: type=%q host=%q port=%d enabled=%v routeTailscaleTraffic=%v",
			cfg.Type, cfg.Host, cfg.Port, cfg.Enabled, cfg.RouteTailscaleTraffic)
		writeProxyConfig(w, m.current())
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// writeProxyConfig writes cfg as the JSON response to w.
func writeProxyConfig(w http.ResponseWriter, cfg ProxyConfig) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(cfg); err != nil {
		log.Printf("proxy: unable to write the proxy configuration: %v", err)
	}
}
