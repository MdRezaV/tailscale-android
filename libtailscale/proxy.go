// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"tailscale.com/envknob"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/packet"
	"tailscale.com/net/tshttpproxy"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack/gro"

	"github.com/tailscale/tailscale-android/libtailscale/proxy"
	"github.com/tailscale/tailscale-android/libtailscale/proxytun"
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

// proxyTestTarget is the address used to check that the proxy works.
const proxyTestTarget = "controlplane.tailscale.com:443"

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

	// RouteDeviceTraffic reports whether the traffic of the device, that
	// is the traffic of the other applications, should be routed through
	// the proxy.
	//
	// The traffic is terminated by the app and forwarded through the
	// proxy. The traffic to the other Tailscale nodes keeps going
	// through the Tailscale tunnel.
	RouteDeviceTraffic bool `json:"routeDeviceTraffic"`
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
	logf  logger.Logf
	store *stateStore

	// limitLogf is a rate-limited version of logf, used for the messages
	// that are logged for every intercepted packet.
	limitLogf logger.Logf

	// netMon is the network monitor of the app. It is set once the backend
	// is created.
	netMon *netmon.Monitor

	// rebind is called after the configuration changes, so that the new
	// connections are made using the new configuration. It is nil until
	// the backend has been created.
	rebind func()

	// reconfigure is called after the configuration changes, so that the
	// VPN is set up again with the new routes. It is nil until the
	// backend has been created.
	reconfigure func()

	// pendingReconfigure reports that the configuration changed before the
	// backend was ready, so that the VPN is set up again when it is.
	pendingReconfigure bool

	mu     sync.Mutex
	cfg    ProxyConfig
	bridge *proxy.Bridge

	// tundev is the TUN wrapper of the engine. The packets of the device
	// are intercepted with it.
	tundev *tstun.Wrapper

	// devices is the TUN device of the app. The packets of the proxied
	// connections are written to it.
	devices *multiTUN

	// stack is the local stack that forwards the traffic of the device
	// through the proxy. It is nil when the traffic of the device is not
	// routed through the proxy.
	//
	// It is read on every packet, so it is not protected by the mutex.
	stack atomic.Pointer[proxytun.Stack]

	// netnsDialer dials outside of the Tailscale tunnel. On Android it
	// also protects the socket from the VPN and binds it to the current
	// network.
	netnsDialer netns.Dialer

	// tailscaleNets are the addresses that are routed through the
	// Tailscale tunnel. The traffic to them is not forwarded through the
	// proxy.
	tailscaleNets atomic.Pointer[netipx.IPSet]

	// deviceTrafficRouted reports whether the VPN currently routes the
	// traffic of the device through the app, that is whether the default
	// route is part of the routes of the VPN.
	deviceTrafficRouted atomic.Bool

	// interceptedPackets is the number of packets of the device that were
	// forwarded through the proxy.
	interceptedPackets atomic.Uint64

	// lastError is the last error that happened while the traffic of the
	// device was forwarded through the proxy. It is nil when there was no
	// error.
	lastError atomic.Pointer[string]
}

// proxyManagerPtr is the proxy manager of the running app, if any. It is
// used by the localapi handler.
var proxyManagerPtr atomic.Pointer[proxyManager]

// newProxyManager returns a new proxy manager, restoring the persisted proxy
// configuration and applying it.
//
// It is created as early as possible, so that the proxy function is
// installed before the app makes any HTTP request.
func newProxyManager(logf logger.Logf, store *stateStore) (*proxyManager, error) {
	m := &proxyManager{
		logf:  logf,
		store: store,
	}
	m.limitLogf = logger.RateLimitedFn(logf, 1*time.Minute, 2, 10)
	m.cfg = m.load()

	// The local bridge forwards the connections to the user's proxy. It
	// is used by the components that only support HTTP proxies.
	bridge, err := proxy.NewBridge(logf, &outboundDialer{m: m})
	if err != nil {
		return nil, fmt.Errorf("unable to start the local proxy bridge: %w", err)
	}
	m.bridge = bridge

	proxyManagerPtr.Store(m)

	// Install the proxy function used by the app's HTTP clients, such as
	// the one used to talk to the control plane. It has to be done before
	// the first HTTP request, as it can only be set once.
	//
	// If it fails, the connections made by the app are still made through
	// the proxy, as the proxy dialer is used for all of them, but the
	// components that only support HTTP proxies, such as the DERP client,
	// will connect directly.
	if err := tshttpproxy.SetProxyFunc(m.proxyFunc); err != nil {
		logf("proxy: unable to install the proxy function: %v", err)
	}

	m.apply()
	m.startWatch()
	return m, nil
}

// startWatch starts the goroutine that watches the configuration, and sets
// the VPN up again if the configuration changed while the backend was not
// ready to do it.
//
// It also logs the state of the proxy regularly, so that it can be seen in
// the logs.
func (m *proxyManager) startWatch() {
	go func() {
		for {
			time.Sleep(30 * time.Second)
			m.mu.Lock()
			pending := m.pendingReconfigure
			m.pendingReconfigure = false
			reconfigure := m.reconfigure
			m.mu.Unlock()
			if pending && reconfigure != nil {
				m.logf("proxy: the configuration changed before the app was ready, setting the VPN up again")
				reconfigure()
			}
			st := m.status()
			m.logf("proxy: status: enabled=%v address=%q route the Tailscale traffic=%v route the device traffic=%v, the device traffic is routed through the app=%v, %v packets and %v connections went through the proxy, %v connections failed",
				st.Enabled, st.Address, st.RouteTailscaleTraffic, st.RouteDeviceTraffic,
				st.DeviceTrafficRouted, st.InterceptedPackets, st.Connections, st.FailedConnections)
			if st.LastError != "" {
				m.logf("proxy: last error: %s", st.LastError)
			}
		}
	}()
}

// setNetMon sets the network monitor of the app, which is used to dial
// outside of the Tailscale tunnel.
func (m *proxyManager) setNetMon(nm *netmon.Monitor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.netMon = nm
	m.netnsDialer = netns.NewDialer(m.logf, nm)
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
	cfg := m.current()

	// Setting the target closes the connections that are currently using
	// the previous proxy, so that the new connections are made through
	// the new proxy.
	m.bridge.SetTarget(m.target())

	if cfg.Enabled {
		m.logf("proxy: using the %s proxy at %s (route the Tailscale traffic: %v, route the device traffic: %v)",
			cfg.Type, cfg.address(), cfg.RouteTailscaleTraffic, cfg.RouteDeviceTraffic)
	} else {
		m.logf("proxy: not using a proxy")
	}

	// Routing the Tailscale traffic through the proxy is done by relaying
	// all the peer traffic over DERP, whose connection is made through
	// the proxy.
	setAlwaysDERP(cfg.Enabled && cfg.RouteTailscaleTraffic)

	m.updateStack()

	if m.rebind != nil {
		m.rebind()
	}
	m.mu.Lock()
	reconfigure := m.reconfigure
	if reconfigure == nil {
		// The backend is not ready yet: the VPN is set up again when it
		// is.
		m.pendingReconfigure = true
	}
	m.mu.Unlock()
	if reconfigure != nil {
		reconfigure()
	}
}

// setRebind sets the function used to re-establish the app's connections
// after the proxy configuration changed.
func (m *proxyManager) setRebind(f func()) {
	m.rebind = f
}

// setReconfigure sets the function used to set up the VPN again after the
// proxy configuration changed.
func (m *proxyManager) setReconfigure(f func()) {
	m.mu.Lock()
	m.reconfigure = f
	pending := m.pendingReconfigure
	m.pendingReconfigure = false
	m.mu.Unlock()
	if pending {
		// The configuration changed before the backend was ready, so the
		// VPN has to be set up again now.
		f()
	}
}

// setTUN sets the TUN device of the app and the TUN wrapper of the engine,
// which are used to intercept the traffic of the device and to send the
// packets of the proxied connections back to it.
//
// It must be called after the netstack has been created, as the netstack
// installs its own interception hook.
func (m *proxyManager) setTUN(tundev *tstun.Wrapper, devices *multiTUN) {
	m.mu.Lock()
	m.tundev = tundev
	m.devices = devices
	m.mu.Unlock()

	orig := tundev.PreFilterPacketOutboundToWireGuardNetstackIntercept
	tundev.PreFilterPacketOutboundToWireGuardNetstackIntercept = func(p *packet.Parsed, t *tstun.Wrapper, g *gro.GRO) (filter.Response, *gro.GRO) {
		// The netstack handles the packets that are addressed to the
		// node itself, such as the queries to the MagicDNS server
		// (100.100.100.100). They are not proxied.
		if orig != nil {
			res, g := orig(p, t, g)
			if res.IsDrop() {
				return res, g
			}
		}
		if m.intercept(p) {
			return filter.DropSilently, g
		}
		return filter.Accept, g
	}
}

// setRoutes sets the routes that are routed through the Tailscale tunnel.
// The traffic to the other addresses is forwarded through the proxy, when
// the user asked for it.
//
// The local addresses are the addresses of the node itself: the traffic to
// them is handled by the app, and is not proxied.
func (m *proxyManager) setRoutes(routes []netip.Prefix, localAddrs []netip.Prefix) {
	set := netipx.IPSetBuilder{}
	for _, r := range routes {
		// The default route is not part of the Tailscale tunnel when the
		// traffic of the device is routed through the proxy.
		if r.Bits() == 0 {
			continue
		}
		set.AddPrefix(r)
	}
	for _, r := range localAddrs {
		set.AddPrefix(r)
	}
	nets, err := set.IPSet()
	if err != nil {
		m.logf("proxy: unable to build the set of the Tailscale routes: %v", err)
		return
	}
	m.tailscaleNets.Store(nets)
}

// intercept reports whether the packet should be forwarded through the
// proxy, and does it.
func (m *proxyManager) intercept(p *packet.Parsed) bool {
	s := m.stack.Load()
	if s == nil {
		return false
	}
	dst := p.Dst.Addr()
	if !dst.IsValid() {
		return false
	}
	if dst.IsMulticast() || dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() {
		// The link-local and the multicast traffic is not proxied.
		return false
	}
	nets := m.tailscaleNets.Load()
	if nets == nil {
		// The routes of the Tailscale tunnel are not known yet, so the
		// traffic is not intercepted: the traffic to the Tailscale nodes
		// must not be proxied.
		return false
	}
	if nets.Contains(dst) {
		// The traffic to the Tailscale nodes goes through the tunnel.
		return false
	}
	m.interceptedPackets.Add(1)
	m.limitLogf("proxy: intercepted a packet to %v", dst)
	// The stack is IPv4 or IPv6, and the packets of the device are
	// injected with the protocol they use.
	s.InjectPacket(p.Buffer(), p.IPVersion == 6)
	return true
}

// setDeviceTrafficRouted records whether the VPN routes the traffic of the
// device through the app.
func (m *proxyManager) setDeviceTrafficRouted(v bool) {
	if m.deviceTrafficRouted.Swap(v) == v {
		return
	}
	if v {
		m.logf("proxy: the VPN now routes the traffic of the device through the app")
	} else {
		m.logf("proxy: the VPN no longer routes the traffic of the device through the app")
	}
}

// setError records the last error that happened while the traffic of the
// device was forwarded through the proxy.
func (m *proxyManager) setError(err error) {
	if err == nil {
		m.lastError.Store(nil)
		return
	}
	s := err.Error()
	m.lastError.Store(&s)
	m.logf("proxy: %v", err)
}

// updateStack starts or stops the local stack that forwards the traffic of
// the device through the proxy.
func (m *proxyManager) updateStack() {
	cfg := m.current()
	want := cfg.Enabled && cfg.RouteDeviceTraffic

	if have := m.stack.Load() != nil; want == have {
		return
	}
	if !want {
		if s := m.stack.Swap(nil); s != nil {
			s.Close()
		}
		return
	}

	s, err := proxytun.New(proxytun.Config{
		Logf:        m.logf,
		MTU:         defaultMTU,
		Dial:        m.dialThroughProxy,
		WritePacket: m.writePacket,
	})
	if err != nil {
		m.setError(fmt.Errorf("unable to start the local stack: %w", err))
		return
	}
	m.stack.Store(s)
	m.setError(nil)
	m.logf("proxy: the traffic of the device is routed through the proxy")
}

// routesDeviceTraffic reports whether the traffic of the device is routed
// through the proxy.
func (m *proxyManager) routesDeviceTraffic() bool {
	cfg := m.current()
	return cfg.Enabled && cfg.RouteDeviceTraffic
}

// dialThroughProxy connects to addr through the user's proxy.
func (m *proxyManager) dialThroughProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	t := m.target()
	if t == nil {
		err := errors.New("proxy: no proxy is configured")
		m.setError(err)
		return nil, err
	}
	conn, err := t.Dial(ctx, &outboundDialer{m: m}, network, addr)
	if err != nil {
		m.setError(fmt.Errorf("unable to connect to %s through the proxy: %w", addr, err))
		return nil, err
	}
	m.logf("proxy: connected to %s through the proxy", addr)
	return conn, nil
}

// writePacket writes a packet to the TUN device of the app.
func (m *proxyManager) writePacket(pkt []byte) error {
	m.mu.Lock()
	devices := m.devices
	m.mu.Unlock()
	if devices == nil {
		return errors.New("proxy: no TUN device")
	}
	_, err := devices.WriteToDevice([][]byte{pkt}, 0)
	return err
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
//
// When the proxy is enabled, all those connections go through the proxy.
func (m *proxyManager) systemDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if isLoopbackAddr(addr) {
		// The local proxy bridge is reached over the loopback interface.
		// Binding such a socket to the current network would fail, so
		// dial it directly.
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if t := m.target(); t != nil && t.Address != addr {
		// The user asked for the connections to be made through the
		// proxy.
		return t.Dial(ctx, &outboundDialer{m: m}, network, addr)
	}
	return m.dialOutbound(ctx, network, addr)
}

// dialOutbound dials addr outside of the Tailscale tunnel.
func (m *proxyManager) dialOutbound(ctx context.Context, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	d := m.netnsDialer
	m.mu.Unlock()
	if d == nil {
		// The backend is not running yet, dial directly.
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return d.DialContext(ctx, network, addr)
}

// outboundDialer dials outside of the Tailscale tunnel, skipping the
// network binding for the loopback addresses.
type outboundDialer struct {
	m *proxyManager
}

func (d *outboundDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d *outboundDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if isLoopbackAddr(addr) {
		// Binding a loopback socket to the current network fails, so
		// dial it directly.
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return d.m.dialOutbound(ctx, network, addr)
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

// ProxyStatus describes the state of the proxy, for the diagnostics shown in
// the app.
type ProxyStatus struct {
	// Enabled reports whether the proxy is enabled.
	Enabled bool `json:"enabled"`

	// Type is the type of the proxy.
	Type string `json:"type"`

	// Address is the "host:port" address of the proxy.
	Address string `json:"address"`

	// RouteTailscaleTraffic reports whether the traffic of the Tailscale
	// tunnel is routed through the proxy.
	RouteTailscaleTraffic bool `json:"routeTailscaleTraffic"`

	// RouteDeviceTraffic reports whether the user asked for the traffic of
	// the device to be routed through the proxy.
	RouteDeviceTraffic bool `json:"routeDeviceTraffic"`

	// DeviceTrafficRouted reports whether the VPN currently routes the
	// traffic of the device through the app. When it is false, the
	// traffic of the other applications of the device does not go through
	// the proxy.
	DeviceTrafficRouted bool `json:"deviceTrafficRouted"`

	// InterceptedPackets is the number of packets of the device that were
	// forwarded through the proxy.
	InterceptedPackets uint64 `json:"interceptedPackets"`

	// Connections is the number of connections of the device that were
	// forwarded through the proxy.
	Connections uint64 `json:"connections"`

	// FailedConnections is the number of connections of the device that
	// could not be forwarded through the proxy.
	FailedConnections uint64 `json:"failedConnections"`

	// LastError is the last error that happened while the traffic of the
	// device was forwarded through the proxy.
	LastError string `json:"lastError"`
}

// status returns the state of the proxy.
func (m *proxyManager) status() ProxyStatus {
	cfg := m.current()
	st := ProxyStatus{
		Enabled:               cfg.Enabled,
		Type:                  cfg.Type,
		RouteTailscaleTraffic: cfg.RouteTailscaleTraffic,
		RouteDeviceTraffic:    cfg.RouteDeviceTraffic,
		DeviceTrafficRouted:   m.deviceTrafficRouted.Load(),
		InterceptedPackets:    m.interceptedPackets.Load(),
	}
	if cfg.Enabled {
		st.Address = cfg.address()
	}
	if s := m.stack.Load(); s != nil {
		stats := s.Stats()
		st.Connections = stats.Connections
		st.FailedConnections = stats.FailedConnections
	}
	if e := m.lastError.Load(); e != nil {
		st.LastError = *e
	}
	return st
}

func init() {
	localapi.Register("proxy-settings", serveProxySettings)
	localapi.Register("proxy-test", serveProxyTest)
	localapi.Register("proxy-status", serveProxyStatus)
}

// serveProxyStatus serves the "proxy-status" localapi endpoint, which
// returns the state of the proxy.
func serveProxyStatus(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	m := proxyManagerPtr.Load()
	if m == nil {
		http.Error(w, "the proxy is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(m.status()); err != nil {
		log.Printf("proxy: unable to write the proxy status: %v", err)
	}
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

// serveProxyTest serves the "proxy-test" localapi endpoint, which checks
// that the proxy can reach the Tailscale servers.
func serveProxyTest(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	m := proxyManagerPtr.Load()
	if m == nil {
		http.Error(w, "the proxy is not available", http.StatusServiceUnavailable)
		return
	}
	if m.target() == nil {
		http.Error(w, "the proxy is not enabled", http.StatusBadRequest)
		return
	}
	if err := m.test(); err != nil {
		log.Printf("proxy: the proxy test failed: %v", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	log.Printf("proxy: the proxy test succeeded")
	w.WriteHeader(http.StatusNoContent)
}

// test checks that the proxy can reach the Tailscale servers, the same way
// the app does it.
func (m *proxyManager) test() error {
	conn, err := net.DialTimeout("tcp", m.bridge.Addr(), 10*time.Second)
	if err != nil {
		return fmt.Errorf("unable to connect to the local proxy bridge: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", proxyTestTarget, proxyTestTarget)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("unable to read the response from the proxy: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the proxy refused the connection to %s: %s", proxyTestTarget, resp.Status)
	}
	return nil
}

// writeProxyConfig writes cfg as the JSON response to w.
func writeProxyConfig(w http.ResponseWriter, cfg ProxyConfig) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(cfg); err != nil {
		log.Printf("proxy: unable to write the proxy configuration: %v", err)
	}
}
