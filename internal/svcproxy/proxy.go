// Package svcproxy is the host-side HTTP proxy behind Tailscale Services in
// https mode.
//
// tailscaled terminates TLS for the Service's MagicDNS name and proxies the
// request here, setting X-Forwarded-For to the caller's tailnet IP. This
// proxy looks the caller up with WhoIs, resolves them to a person through
// Users, checks the Service's allow list, replaces any identity headers the
// client sent with ones describing the caller, and forwards the request to
// one of the Service's pods on this node, chosen by Host.
//
// The identity headers are only trustworthy because the pod port is
// tailnet-only: the firewall drops anything that didn't come from this host,
// so a pod can't be reached around the proxy.
package svcproxy

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"tailscale.com/client/tailscale/apitype"
)

// Identity headers set on proxied requests. Any header with HeaderPrefix, any
// of the Tailscale user headers, and the Route's UserHeader, sent by the
// client, are removed first.
const (
	HeaderPrefix = "X-Tailnet-"
	// HeaderUser is the person: their Tailscale login, for a device they own
	// or a relayed device listed under them in Users. Unset if the caller
	// isn't a known person.
	HeaderUser = "X-Tailnet-User"
	// HeaderName is the person's display name, from Users, or Tailscale for
	// a device they own.
	HeaderName = "X-Tailnet-Name"
	// HeaderGroups is the person's groups from Users, comma separated.
	HeaderGroups = "X-Tailnet-Groups"
	// HeaderKind is "user" for a device owned by a user, "relayed" for a
	// device behind the network relay, "tagged" for any other tagged node.
	HeaderKind = "X-Tailnet-Kind"
	// HeaderNode is the caller's MagicDNS name, e.g. "laptop.tail1234.ts.net".
	HeaderNode = "X-Tailnet-Node"
	// HeaderTags is the caller's ACL tags, comma separated.
	HeaderTags = "X-Tailnet-Tags"
	// HeaderRelayUser is the relayed device's owner as the relay knows them
	// (the passidp subject). Only set for kind "relayed".
	HeaderRelayUser = "X-Tailnet-Relay-User"
	// HeaderRelayDevice is the relayed device's ID (its attested serial,
	// uppercase). Only set for kind "relayed".
	HeaderRelayDevice = "X-Tailnet-Relay-Device"

	// Tailscale's own identity headers, as tailscaled's serve sets them for
	// devices owned by a user. The proxy sets them to the person for relayed
	// devices too, so apps that understand them work for both.
	headerTSLogin = "Tailscale-User-Login"
	headerTSName  = "Tailscale-User-Name"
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
	routes map[string]Route
	users  *Users
}

// Route is where requests for one MagicDNS name go, and who may make them.
type Route struct {
	Backends []netip.AddrPort
	// Allow, if not empty, admits only callers matching one of these
	// selectors; everyone else gets a 403. See ParseSelector.
	Allow []string
	// UserHeader, if set, is another header to put the person's login in,
	// for apps that expect e.g. Remote-User.
	UserHeader string
}

type backendKey struct{}

// New returns a Proxy with no routes and no users.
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

// SetRoutes replaces the routing table, keyed by MagicDNS name.
func (p *Proxy) SetRoutes(routes map[string]Route) {
	m := make(map[string]Route, len(routes))
	for h, rt := range routes {
		if len(rt.Backends) > 0 {
			rt.Backends, rt.Allow = slices.Clone(rt.Backends), slices.Clone(rt.Allow)
			m[strings.ToLower(h)] = rt
		}
	}
	p.mu.Lock()
	p.routes = m
	p.mu.Unlock()
}

// SetUsers replaces the user directory. nil means no one is known.
func (p *Proxy) SetUsers(u *Users) {
	p.mu.Lock()
	p.users = u
	p.mu.Unlock()
}

func (p *Proxy) lookup(host string) (Route, *Users, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	rt, ok := p.routes[strings.ToLower(strings.TrimSuffix(host, "."))]
	return rt, p.users, ok && len(rt.Backends) > 0
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, users, ok := p.lookup(r.Host)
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

	id := p.identify(who, users)
	if !id.Allowed(rt.Allow) {
		log.Printf("svcproxy: %s %s: denied %s", r.Host, r.URL.Path, id)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	be := rt.Backends[rand.IntN(len(rt.Backends))]
	r = r.Clone(context.WithValue(r.Context(), backendKey{}, be))
	for k := range r.Header {
		if strings.HasPrefix(k, HeaderPrefix) {
			delete(r.Header, k)
		}
	}
	r.Header.Del(headerTSLogin)
	r.Header.Del(headerTSName)
	if rt.UserHeader != "" {
		r.Header.Del(rt.UserHeader)
	}
	id.setHeaders(r.Header, rt.UserHeader)
	p.rp.ServeHTTP(w, r)
}

// Identity is who a caller is, as far as the proxy can tell.
type Identity struct {
	// User is the person's login, if the caller is a known person: a device
	// they own, or a relayed device listed under them in Users.
	User   string
	Name   string
	Groups []string

	Kind        string // "user", "relayed" or "tagged"
	Node        string // MagicDNS name
	Tags        []string
	RelayUser   string // kind "relayed" only
	RelayDevice string // kind "relayed" only
}

func (id Identity) String() string {
	var s string
	switch id.Kind {
	case "user":
		s = fmt.Sprintf("user device %s", id.Node)
	case "relayed":
		s = fmt.Sprintf("relayed device %s of %s (%s)", id.RelayDevice, id.RelayUser, id.Node)
	default:
		s = fmt.Sprintf("tagged node %s (%s)", id.Node, strings.Join(id.Tags, ","))
	}
	if id.User != "" {
		s += " as " + id.User
	}
	return s
}

func (p *Proxy) identify(who *apitype.WhoIsResponse, users *Users) Identity {
	id := Identity{Node: strings.TrimSuffix(who.Node.Name, ".")}
	if !who.Node.IsTagged() {
		id.Kind = "user"
		if who.UserProfile != nil {
			id.User, id.Name = who.UserProfile.LoginName, who.UserProfile.DisplayName
		}
	} else {
		id.Kind = "tagged"
		id.Tags = slices.Clone(who.Node.Tags)
		if p.RelayDeviceTag != "" && slices.Contains(id.Tags, p.RelayDeviceTag) {
			if user, dev, ok := parseRelayHostname(who.Node.Hostinfo.Hostname()); ok {
				id.Kind, id.RelayUser, id.RelayDevice = "relayed", user, dev
			} else {
				log.Printf("svcproxy: %s has %s but hostname %q isn't rd-<user>-<device>", id.Node, p.RelayDeviceTag, who.Node.Hostinfo.Hostname())
			}
		}
	}
	if u := users.lookup(id.User, id.RelayUser); u != nil {
		id.User = u.Login
		if u.Name != "" {
			id.Name = u.Name
		}
		id.Groups = slices.Clone(u.Groups)
	}
	return id
}

func (id Identity) setHeaders(h http.Header, userHeader string) {
	h.Set(HeaderKind, id.Kind)
	h.Set(HeaderNode, id.Node)
	if id.User != "" {
		h.Set(HeaderUser, id.User)
		h.Set(headerTSLogin, encHeader(id.User))
		if userHeader != "" {
			h.Set(userHeader, id.User)
		}
	}
	if id.Name != "" {
		h.Set(HeaderName, encHeader(id.Name))
		h.Set(headerTSName, encHeader(id.Name))
	}
	if len(id.Groups) > 0 {
		h.Set(HeaderGroups, strings.Join(id.Groups, ","))
	}
	if len(id.Tags) > 0 {
		h.Set(HeaderTags, strings.Join(id.Tags, ","))
	}
	if id.Kind == "relayed" {
		h.Set(HeaderRelayUser, id.RelayUser)
		h.Set(HeaderRelayDevice, id.RelayDevice)
	}
}

// encHeader makes v safe as a header value the way tailscaled does: ASCII
// as is, other UTF-8 RFC 2047 Q-encoded, invalid UTF-8 dropped.
func encHeader(v string) string {
	if !utf8.ValidString(v) {
		return ""
	}
	return mime.QEncoding.Encode("utf-8", v)
}

// ParseSelector checks an allow selector:
//
//   - user:<login>       that person: a device they own, or a relayed device
//     listed under them in Users
//   - group:<name>       anyone in that group in Users
//   - relay-user:<id>    any relayed device with that relay user ID, whether
//     or not it's in Users
//   - tag:<name>         a tagged node with that tag, relayed or not
func ParseSelector(s string) error {
	k, v, ok := strings.Cut(s, ":")
	if !ok || v == "" {
		return fmt.Errorf("selector %q: want user:<login>, group:<name>, relay-user:<id> or tag:<name>", s)
	}
	switch k {
	case "user", "group", "relay-user", "tag":
		return nil
	}
	return fmt.Errorf("selector %q: unknown kind %q", s, k)
}

// Allowed reports whether id matches one of the selectors. No selectors
// allows everyone.
func (id Identity) Allowed(selectors []string) bool {
	if len(selectors) == 0 {
		return true
	}
	for _, s := range selectors {
		k, v, _ := strings.Cut(s, ":")
		switch k {
		case "user":
			if id.User != "" && id.User == v {
				return true
			}
		case "group":
			if slices.Contains(id.Groups, v) {
				return true
			}
		case "relay-user":
			if id.Kind == "relayed" && id.RelayUser == v {
				return true
			}
		case "tag":
			if slices.Contains(id.Tags, s) {
				return true
			}
		}
	}
	return false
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
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return "", "", false
		}
	}
	return user, strings.ToUpper(device), true
}
