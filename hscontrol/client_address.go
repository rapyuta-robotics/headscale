package hscontrol

import (
	"context"
	"net/http"
	"net/netip"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

const realIPHeader = "X-Real-IP"

type clientAddressKey struct{}

// clientAddress is where a connection comes from, and how we know it. It is
// empty if that is not known.
type clientAddress struct {
	address netip.Addr
	source  v1.MachineEventAddressSource
}

// clientAddress finds the address of the client. Only a trusted proxy may name
// it, and only with exactly one X-Real-IP. X-Forwarded-For is never read,
// because its first part comes from the client. Without trusted proxies nothing
// is reported.
func (c MachineEventsConfig) clientAddress(req *http.Request) clientAddress {
	if len(c.TrustedProxies) == 0 {
		return clientAddress{}
	}

	remote, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return clientAddress{}
	}

	peer := remote.Addr().Unmap()

	for _, proxy := range c.TrustedProxies {
		if proxy.Contains(peer) {
			return addressFromProxy(req.Header.Values(realIPHeader))
		}
	}

	return clientAddress{peer.WithZone(""), v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_SOCKET}
}

func addressFromProxy(values []string) clientAddress {
	if len(values) != 1 {
		return clientAddress{}
	}

	address, err := netip.ParseAddr(values[0])
	if err != nil || address.Zone() != "" {
		return clientAddress{}
	}

	return clientAddress{address.Unmap(), v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_PROXY}
}

func (c clientAddress) addTo(event *v1.MachineEvent) *v1.MachineEvent {
	if c.address.IsValid() {
		event.ClientAddress, event.ClientAddressSource = c.address.String(), c.source
	}

	return event
}

// withClientAddress keeps the address for all requests of a Noise connection.
func withClientAddress(ctx context.Context, client clientAddress) context.Context {
	return context.WithValue(ctx, clientAddressKey{}, client)
}

// clientAddressOf returns the address of the connection that req belongs to. In
// a Noise connection, the headers of req come from the client itself and don't
// count.
func (h *Headscale) clientAddressOf(req *http.Request) clientAddress {
	if client, ok := req.Context().Value(clientAddressKey{}).(clientAddress); ok {
		return client
	}

	return h.cfg.MachineEvents.clientAddress(req)
}
