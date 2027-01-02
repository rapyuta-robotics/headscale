package hscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"tailscale.com/control/controlhttp"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

const (
	unknownSource = v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_UNSPECIFIED
	fromProxy     = v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_PROXY
	fromSocket    = v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_SOCKET
)

func TestClientAddress(t *testing.T) {
	proxies := []string{"10.1.0.0/16", "2001:db8:1::/48"}

	for name, test := range map[string]struct {
		proxies []string
		remote  string
		realIP  []string
		want    string
		source  v1.MachineEventAddressSource
	}{
		"off":                         {nil, "10.1.2.3:4000", []string{"192.0.2.7"}, "", unknownSource},
		"proxy":                       {proxies, "10.1.2.3:4000", []string{"192.0.2.7"}, "192.0.2.7", fromProxy},
		"proxy, IPv6":                 {proxies, "[2001:db8:1::5]:4000", []string{"2001:db8:2::7"}, "2001:db8:2::7", fromProxy},
		"proxy, mapped":               {proxies, "[::ffff:10.1.2.3]:4000", []string{"::ffff:192.0.2.7"}, "192.0.2.7", fromProxy},
		"proxy, no header":            {proxies, "10.1.2.3:4000", nil, "", unknownSource},
		"proxy, empty":                {proxies, "10.1.2.3:4000", []string{""}, "", unknownSource},
		"proxy, two headers":          {proxies, "10.1.2.3:4000", []string{"192.0.2.7", "192.0.2.8"}, "", unknownSource},
		"proxy, two in one":           {proxies, "10.1.2.3:4000", []string{"192.0.2.7, 192.0.2.8"}, "", unknownSource},
		"proxy, with port":            {proxies, "10.1.2.3:4000", []string{"192.0.2.7:80"}, "", unknownSource},
		"proxy, with zone":            {proxies, "10.1.2.3:4000", []string{"fe80::1%eth0"}, "", unknownSource},
		"proxy, no address":           {proxies, "10.1.2.3:4000", []string{"somewhere"}, "", unknownSource},
		"somebody else with a header": {proxies, "10.2.2.3:4000", []string{"192.0.2.7"}, "10.2.2.3", fromSocket},
		"socket without address":      {proxies, "@", []string{"192.0.2.7"}, "", unknownSource},
	} {
		t.Run(name, func(t *testing.T) {
			var config MachineEventsConfig
			for _, p := range test.proxies {
				config.TrustedProxies = append(config.TrustedProxies, netip.MustParsePrefix(p))
			}

			req := httptest.NewRequest(http.MethodPost, ts2021UpgradePath, nil)
			req.RemoteAddr = test.remote
			req.Header["X-Real-Ip"] = test.realIP
			req.Header.Set("X-Forwarded-For", "198.51.100.1")

			event := (&MachineEvent{}).from(config.clientAddress(req)).toProto()
			assert.Equal(t, test.want, event.GetClientAddress())
			assert.Equal(t, test.source, event.GetClientAddressSource())
		})
	}
}

// noiseNet is a headscale behind a reverse proxy, as in real life. The proxy
// knows an address for each connection.
type noiseNet struct {
	app   *Headscale
	proxy *url.URL

	mu    sync.Mutex
	names map[string]string
}

func newNoiseNet(t *testing.T, trusted ...string) *noiseNet {
	t.Helper()

	app := eventsApp(t, true)
	private := key.NewMachine()
	app.noisePrivateKey = &private
	app.registrationCache = cache.New(time.Minute, time.Minute)

	for _, network := range trusted {
		app.cfg.MachineEvents.TrustedProxies = append(
			app.cfg.MachineEvents.TrustedProxies, netip.MustParsePrefix(network),
		)
	}

	server := httptest.NewServer(http.HandlerFunc(app.NoiseUpgradeHandler))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	n := &noiseNet{app: app, names: make(map[string]string)}
	forward := httputil.NewSingleHostReverseProxy(target)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		r.Header.Set(realIPHeader, n.names[r.RemoteAddr])
		n.mu.Unlock()
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)

	n.proxy, err = url.Parse(proxy.URL)
	require.NoError(t, err)

	return n
}

// noiseMachine is a machine that keeps its keys.
type noiseMachine struct {
	name    string
	machine key.MachinePrivate
	node    key.NodePrivate
}

func newNoiseMachine(name string) *noiseMachine {
	return &noiseMachine{name: name, machine: key.NewMachine(), node: key.NewNode()}
}

// connect opens a Noise connection that the proxy names as address.
func (n *noiseNet) connect(t *testing.T, m *noiseMachine, address string) *http2.ClientConn {
	t.Helper()

	dialer := controlhttp.Dialer{
		Hostname: n.proxy.Hostname(), HTTPPort: n.proxy.Port(), HTTPSPort: "1",
		MachineKey: m.machine, ControlKey: n.app.noisePrivateKey.Public(),
		// The server sends nothing of its own before HTTP/2 to this version.
		ProtocolVersion: earlyNoiseCapabilityVersion - 1,
		Dialer: func(ctx context.Context, network, to string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, to)
			if err == nil {
				n.mu.Lock()
				n.names[conn.LocalAddr().String()] = address
				n.mu.Unlock()
			}

			return conn, err
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := dialer.Dial(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	client, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
	require.NoError(t, err)

	return client
}

func (m *noiseMachine) send(conn *http2.ClientConn, authKey string, expiry time.Time) (int, error) {
	request := tailcfg.RegisterRequest{
		NodeKey: m.node.Public(), Expiry: expiry, Hostinfo: &tailcfg.Hostinfo{Hostname: m.name},
	}
	request.Auth.AuthKey = authKey

	body, err := json.Marshal(request)
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequest(http.MethodPost, "http://headscale/machine/register", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}

	// The machine itself can write what it wants here.
	req.Header.Set(realIPHeader, "198.51.100.66")
	req.Header.Set("X-Forwarded-For", "198.51.100.67")

	response, err := conn.RoundTrip(req)
	if err != nil {
		return 0, err
	}

	return response.StatusCode, response.Body.Close()
}

func (m *noiseMachine) register(t *testing.T, conn *http2.ClientConn, key string) {
	t.Helper()

	code, err := m.send(conn, key, time.Time{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
}

func TestEventHasTheAddressOfItsConnection(t *testing.T) {
	n := newNoiseNet(t, "127.0.0.0/8")
	user(t, n.app, "lab")
	key := preAuthKey(t, n.app, "lab", true, false)
	m := newNoiseMachine("one")

	first := n.connect(t, m, "192.0.2.1")
	second := n.connect(t, m, "192.0.2.2")
	third := n.connect(t, m, "192.0.2.3")

	m.register(t, first, key.Key)

	code, err := m.send(second, "", time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)

	m.register(t, third, key.Key)

	// These have no connection of the machine.
	machine, err := n.app.GetMachine("lab", "one")
	require.NoError(t, err)
	require.NoError(t, n.app.ExpireMachine(machine))
	require.NoError(t, n.app.DeleteMachine(machine))

	events := stored(t, n.app)
	require.Equal(t, []v1.MachineEventType{registered, loggedOut, reauthorized, byRequest, deleted}, types(events))

	for i, want := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "", ""} {
		source := fromProxy
		if want == "" {
			source = unknownSource
		}

		assert.Equal(t, want, events[i].toProto().GetClientAddress(), types(events)[i])
		assert.Equal(t, source, events[i].toProto().GetClientAddressSource(), types(events)[i])
	}
}

func TestManyConnectionsKeepTheirAddresses(t *testing.T) {
	const machines = 20

	n := newNoiseNet(t, "127.0.0.0/8")
	user(t, n.app, "lab")
	key := preAuthKey(t, n.app, "lab", true, false)

	all, conns := make([]*noiseMachine, machines), make([]*http2.ClientConn, machines)
	for i := range all {
		all[i] = newNoiseMachine(fmt.Sprintf("m%d", i))
		conns[i] = n.connect(t, all[i], fmt.Sprintf("192.0.2.%d", i+1))
	}

	var group sync.WaitGroup
	for i := range all {
		group.Add(1)

		go func(i int) {
			defer group.Done()

			code, err := all[i].send(conns[i], key.Key, time.Time{})
			assert.NoError(t, err)
			assert.Equal(t, http.StatusOK, code)
		}(i)
	}
	group.Wait()

	found := make(map[string]string)
	for _, event := range stored(t, n.app) {
		found[event.Hostname] = event.ClientAddress
	}

	require.Len(t, found, machines)
	for i, m := range all {
		assert.Equal(t, fmt.Sprintf("192.0.2.%d", i+1), found[m.name])
	}
}

func TestAddressWithoutATrustedProxy(t *testing.T) {
	for name, test := range map[string]struct {
		trusted []string
		want    string
	}{
		"off":             {nil, ""},
		"another network": {[]string{"10.1.0.0/16"}, "127.0.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNoiseNet(t, test.trusted...)
			user(t, n.app, "lab")
			m := newNoiseMachine("one")
			m.register(t, n.connect(t, m, "192.0.2.1"), preAuthKey(t, n.app, "lab", true, false).Key)

			events := stored(t, n.app)
			require.Len(t, events, 1)
			assert.Equal(t, test.want, events[0].ClientAddress)
		})
	}
}

// A log from before has no columns for the address.
func TestLogFromBeforeGetsTheAddress(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "lab")
	key := preAuthKey(t, app, "lab", true, false)
	join(t, app, "before", key)

	for _, column := range []string{"client_address", "client_address_source"} {
		require.NoError(t, app.db.Exec("ALTER TABLE machine_events DROP COLUMN "+column).Error)
	}

	require.NoError(t, app.initMachineEvents(app.db))
	join(t, app, "after", key)

	// What a server of the version before writes.
	require.NoError(t, app.db.Exec("UPDATE machine_events SET client_address = NULL, client_address_source = NULL").Error)

	events := stored(t, app)
	require.Len(t, events, 2)
	assert.Empty(t, events[0].toProto().GetClientAddress())
	assert.Equal(t, unknownSource, events[1].toProto().GetClientAddressSource())
}
