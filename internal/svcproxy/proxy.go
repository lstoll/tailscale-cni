// Package svcproxy is the host-side HTTP proxy behind Tailscale Services in
// https mode.
//
// tailscaled terminates TLS for the Service's MagicDNS name and proxies the
// request here, setting X-Forwarded-For to the caller's tailnet IP. This
// proxy looks the caller up with WhoIs, replaces any identity headers the
// client sent with ones describing the caller, and forwards the request to
// one of the Service's pods on this node, chosen by Host.
//
// The identity headers are only trustworthy because the pod port is
// tailnet-only: the firewall drops anything that didn't come from this host,
// so a pod can't be reached around the proxy.
package svcproxy

import (
	"context"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"tailscale.com/client/tailscale/apitype"
)

// Identity headers set on every proxied request. Any header with
// HeaderPrefix sent by the client is removed first.
const (
	HeaderPrefix = "X-Tailnet-"
	// HeaderKind is "user" for a device owned by a user, "relayed" for a
	// device behind the network relay, "tagged" for any other tagged node.
	HeaderKind = "X-Tailnet-Kind"
	// HeaderUser is the owning user's login name. Only set for kind "user".
	HeaderUser = "X-Tailnet-User"
	// HeaderNode is the caller's MagicDNS name, e.g. "laptop.tail1234.ts.net".
	HeaderNode = "X-Tailnet-Node"
	// HeaderTags is the caller's ACL tags, comma separated. Only set for
	// kind "tagged".
	HeaderTags = "X-Tailnet-Tags"
	// HeaderRelayUser is the relayed device's owner as the relay knows them
	// (the passidp subject). Only set for kind "relayed".
	HeaderRelayUser = "X-Tailnet-Relay-User"
	// HeaderRelayDevice is the relayed device's ID (its attested serial,
	// uppercase). Only set for kind "relayed".
	HeaderRelayDevice = "X-Tailnet-Relay-Device"
)

// DefaultRelayDeviceTag is the tag the network relay puts on the per-device
// nodes it runs. Only the relay can mint nodes with it, so their hostname is
// trusted to carry the device's identity.
const DefaultRelayDeviceTag = "tag:relay-device"

// WhoIser looks up a tailnet peer by IP.
type WhoIser interface {
	WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error)
}

// Proxy routes requests from tailscaled to local pods by Host.
type Proxy struct {
	whois WhoIser
	rp    *httputil.ReverseProxy
	// RelayDeviceTag marks nodes run by the network relay for one device
	// each. Empty disables relayed identities. Set before serving.
	RelayDeviceTag string

	mu     sync.RWMutex
	routes map[string][]netip.AddrPort
}

type backendKey struct{}

// New returns a Proxy with no routes.
func New(w WhoIser) *Proxy {
	p := &Proxy{whois: w, RelayDeviceTag: DefaultRelayDeviceTag}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			be := pr.In.Context().Value(backendKey{}).(netip.AddrPort)
			pr.SetURL(&url.URL{Scheme: "http", Host: be.String()})
			pr.Out.Host = pr.In.Host
			// Rewrite strips these from the outbound request; pass on
			// tailscaled's values unchanged.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header.Get(h); v != "" {
					pr.Out.Header.Set(h, v)
				}
			}
		},
		ErrorLog: log.Default(),
	}
	return p
}

// SetRoutes replaces the routing table: MagicDNS name -> local backends.
func (p *Proxy) SetRoutes(routes map[string][]netip.AddrPort) {
	m := make(map[string][]netip.AddrPort, len(routes))
	for h, be := range routes {
		if len(be) > 0 {
			m[strings.ToLower(h)] = slices.Clone(be)
		}
	}
	p.mu.Lock()
	p.routes = m
	p.mu.Unlock()
}

func (p *Proxy) backend(host string) (netip.AddrPort, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p.mu.RLock()
	be := p.routes[strings.ToLower(strings.TrimSuffix(host, "."))]
	p.mu.RUnlock()
	if len(be) == 0 {
		return netip.AddrPort{}, false
	}
	return be[rand.IntN(len(be))], true
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	be, ok := p.backend(r.Host)
	if !ok {
		http.Error(w, "no backend for "+r.Host, http.StatusServiceUnavailable)
		return
	}
	src, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Forwarded-For")))
	if err != nil {
		http.Error(w, "missing caller address", http.StatusBadRequest)
		return
	}
	who, err := p.whois.WhoIs(r.Context(), src.String())
	if err != nil || who.Node == nil {
		log.Printf("svcproxy: %s %s: whois %s: %v", r.Host, r.URL.Path, src, err)
		http.Error(w, "unknown caller", http.StatusForbidden)
		return
	}

	r = r.Clone(context.WithValue(r.Context(), backendKey{}, be))
	for k := range r.Header {
		if strings.HasPrefix(k, HeaderPrefix) {
			delete(r.Header, k)
		}
	}
	p.setIdentity(r.Header, who)
	p.rp.ServeHTTP(w, r)
}

func (p *Proxy) setIdentity(h http.Header, who *apitype.WhoIsResponse) {
	h.Set(HeaderNode, strings.TrimSuffix(who.Node.Name, "."))
	if who.Node.IsTagged() {
		h.Set(HeaderTags, strings.Join(who.Node.Tags, ","))
		if p.RelayDeviceTag != "" && slices.Contains(who.Node.Tags, p.RelayDeviceTag) {
			if user, dev, ok := parseRelayHostname(who.Node.Hostinfo.Hostname()); ok {
				h.Set(HeaderKind, "relayed")
				h.Set(HeaderRelayUser, user)
				h.Set(HeaderRelayDevice, dev)
				return
			}
			log.Printf("svcproxy: %s has %s but hostname %q isn't rd-<user>-<device>", who.Node.Name, p.RelayDeviceTag, who.Node.Hostinfo.Hostname())
		}
		h.Set(HeaderKind, "tagged")
		return
	}
	h.Set(HeaderKind, "user")
	if who.UserProfile != nil {
		h.Set(HeaderUser, who.UserProfile.LoginName)
	}
}

// parseRelayHostname splits a relay device node's hostname,
// "rd-<user>-<device-id lowercased>", e.g.
// "rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx". The device ID has no
// hyphens, so it's everything after the last one. It must be read from
// Hostinfo, which is exactly what the relay set: the MagicDNS name can get a
// "-1" suffix on a collision.
func parseRelayHostname(hn string) (user, device string, ok bool) {
	rest, ok := strings.CutPrefix(hn, "rd-")
	if !ok {
		return "", "", false
	}
	i := strings.LastIndexByte(rest, '-')
	if i <= 0 || i == len(rest)-1 {
		return "", "", false
	}
	user, device = rest[:i], rest[i+1:]
	for _, c := range device {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return "", "", false
		}
	}
	return user, strings.ToUpper(device), true
}
