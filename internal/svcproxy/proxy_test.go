package svcproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type fakeWhoIs map[string]*apitype.WhoIsResponse

func (f fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if r, ok := f[addr]; ok {
		return r, nil
	}
	return nil, errors.New("no such peer")
}

func TestProxy(t *testing.T) {
	var got *http.Request
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	be := netip.MustParseAddrPort(backend.Listener.Addr().String())

	p := New(fakeWhoIs{
		"100.64.0.1": {
			Node:        &tailcfg.Node{Name: "laptop.tail1234.ts.net."},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
		},
		"100.64.0.2": {
			Node:        &tailcfg.Node{Name: "nuc.tail1234.ts.net.", Tags: []string{"tag:server", "tag:home"}},
			UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"},
		},
		"100.64.0.3": {
			Node: &tailcfg.Node{
				Name:     "rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx-1.tail1234.ts.net.",
				Tags:     []string{"tag:relay-device"},
				Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx"}).View(),
			},
		},
		"100.64.0.4": {
			Node: &tailcfg.Node{
				Name:     "imposter.tail1234.ts.net.",
				Tags:     []string{"tag:server"},
				Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx"}).View(),
			},
		},
	})
	p.SetRoutes(map[string]Route{
		"Web.tail1234.ts.net":    {Backends: []netip.AddrPort{be}},
		"locked.tail1234.ts.net": {Backends: []netip.AddrPort{be}, Allow: []string{"user:alice@example.com", "relay-user:01965028-e3d9-7023-ba57-7320ef6e4891"}},
	})
	front := httptest.NewServer(p)
	defer front.Close()

	do := func(host, xff string, extra http.Header) int {
		t.Helper()
		got = nil
		req, _ := http.NewRequest("GET", front.URL+"/pub?x=1", nil)
		req.Host = host
		for k, v := range extra {
			req.Header[k] = v
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// User device; a spoofed identity header from the client is replaced.
	if c := do("web.tail1234.ts.net", "100.64.0.1", http.Header{"X-Tailnet-User": {"mallory"}, "X-Tailnet-Tags": {"tag:admin"}}); c != 200 {
		t.Fatalf("user: status %d", c)
	}
	want := map[string]string{
		HeaderKind: "user", HeaderUser: "alice@example.com", HeaderNode: "laptop.tail1234.ts.net", HeaderTags: "",
		"X-Forwarded-For": "100.64.0.1", "X-Forwarded-Proto": "https",
	}
	for k, v := range want {
		if g := got.Header.Get(k); g != v {
			t.Errorf("user: %s = %q, want %q", k, g, v)
		}
	}
	if got.Host != "web.tail1234.ts.net" || got.URL.RequestURI() != "/pub?x=1" {
		t.Errorf("user: host %q uri %q", got.Host, got.URL.RequestURI())
	}

	// Tagged node, Host with port.
	if c := do("web.tail1234.ts.net:443", "100.64.0.2", nil); c != 200 {
		t.Fatalf("tagged: status %d", c)
	}
	want = map[string]string{HeaderKind: "tagged", HeaderUser: "", HeaderNode: "nuc.tail1234.ts.net", HeaderTags: "tag:server,tag:home"}
	for k, v := range want {
		if g := got.Header.Get(k); g != v {
			t.Errorf("tagged: %s = %q, want %q", k, g, v)
		}
	}

	// Relayed device: identity from Hostinfo, not the (suffixed) DNS name.
	if c := do("web.tail1234.ts.net", "100.64.0.3", nil); c != 200 {
		t.Fatalf("relayed: status %d", c)
	}
	want = map[string]string{
		HeaderKind: "relayed", HeaderRelayUser: "01965028-e3d9-7023-ba57-7320ef6e4891", HeaderRelayDevice: "P2WD92XWFX",
		HeaderTags: "tag:relay-device", HeaderUser: "",
	}
	for k, v := range want {
		if g := got.Header.Get(k); g != v {
			t.Errorf("relayed: %s = %q, want %q", k, g, v)
		}
	}

	// An rd- hostname without the relay tag is just a tagged node.
	if c := do("web.tail1234.ts.net", "100.64.0.4", nil); c != 200 {
		t.Fatalf("imposter: status %d", c)
	}
	if k, d := got.Header.Get(HeaderKind), got.Header.Get(HeaderRelayDevice); k != "tagged" || d != "" {
		t.Errorf("imposter: kind %q device %q", k, d)
	}

	for _, tc := range []struct {
		name, host, xff string
		code            int
	}{
		{"unknown host", "other.tail1234.ts.net", "100.64.0.1", 503},
		{"no xff", "web.tail1234.ts.net", "", 400},
		{"unknown peer", "web.tail1234.ts.net", "100.64.0.9", 403},
		{"locked: tagged", "locked.tail1234.ts.net", "100.64.0.2", 403},
		{"locked: rd- name without relay tag", "locked.tail1234.ts.net", "100.64.0.4", 403},
	} {
		if c := do(tc.host, tc.xff, nil); c != tc.code || got != nil {
			t.Errorf("%s: status %d, reached backend %v; want %d", tc.name, c, got != nil, tc.code)
		}
	}
}

func TestLockedRoute(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer backend.Close()
	be := netip.MustParseAddrPort(backend.Listener.Addr().String())
	p := New(fakeWhoIs{
		"100.64.0.1": {Node: &tailcfg.Node{Name: "laptop."}, UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"}},
		"100.64.0.5": {Node: &tailcfg.Node{Name: "phone."}, UserProfile: &tailcfg.UserProfile{LoginName: "bob@example.com"}},
		"100.64.0.3": {Node: &tailcfg.Node{Name: "rd.", Tags: []string{"tag:relay-device"}, Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-u1-dev1"}).View()}},
		"100.64.0.6": {Node: &tailcfg.Node{Name: "rd2.", Tags: []string{"tag:relay-device"}, Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-u2-dev2"}).View()}},
		"100.64.0.7": {Node: &tailcfg.Node{Name: "ci.", Tags: []string{"tag:ci"}}},
	})
	p.SetRoutes(map[string]Route{"locked.ts.net": {Backends: []netip.AddrPort{be}, Allow: []string{"user:alice@example.com", "relay-user:u1", "tag:ci"}}})
	front := httptest.NewServer(p)
	defer front.Close()
	for xff, want := range map[string]int{"100.64.0.1": 200, "100.64.0.5": 403, "100.64.0.3": 200, "100.64.0.6": 403, "100.64.0.7": 200} {
		req, _ := http.NewRequest("GET", front.URL+"/", nil)
		req.Host = "locked.ts.net"
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", xff, resp.StatusCode, want)
		}
	}
}

func TestParseSelector(t *testing.T) {
	for s, ok := range map[string]bool{"user:a@b": true, "group:owner": true, "relay-user:u1": true, "tag:ci": true, "user:": false, "node:x": false, "alice": false} {
		if err := ParseSelector(s); (err == nil) != ok {
			t.Errorf("%q: err %v, want ok=%v", s, err, ok)
		}
	}
}

func TestParseRelayHostname(t *testing.T) {
	for _, tc := range []struct {
		in, user, dev string
		ok            bool
	}{
		{"rd-01965028-e3d9-7023-ba57-7320ef6e4891-p2wd92xwfx", "01965028-e3d9-7023-ba57-7320ef6e4891", "P2WD92XWFX", true},
		{"rd-u-d1", "u", "D1", true},
		{"rd-p2wd92xwfx", "", "", false},
		{"rd--abc", "", "", false},
		{"rd-u-", "", "", false},
		{"laptop", "", "", false},
		{"rd-u-ab_c", "", "", false},
	} {
		u, d, ok := parseRelayHostname(tc.in)
		if u != tc.user || d != tc.dev || ok != tc.ok {
			t.Errorf("%q: got (%q, %q, %v), want (%q, %q, %v)", tc.in, u, d, ok, tc.user, tc.dev, tc.ok)
		}
	}
}

func TestUsers(t *testing.T) {
	users, err := ParseUsers([]byte(`
users:
  alice@example.com:
    name: Alice Ö
    relayUsers: [u1, u1b]
    groups: [owner, family]
  bob@example.com:
    relayUsers: [u2]
`))
	if err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r }))
	defer backend.Close()
	be := netip.MustParseAddrPort(backend.Listener.Addr().String())
	p := New(fakeWhoIs{
		"100.64.0.1": {Node: &tailcfg.Node{Name: "laptop."}, UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com", DisplayName: "alice-ts"}},
		"100.64.0.3": {Node: &tailcfg.Node{Name: "rd.", Tags: []string{"tag:relay-device"}, Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-u1b-dev1"}).View()}},
		"100.64.0.6": {Node: &tailcfg.Node{Name: "rd2.", Tags: []string{"tag:relay-device"}, Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-u2-dev2"}).View()}},
		"100.64.0.8": {Node: &tailcfg.Node{Name: "rd3.", Tags: []string{"tag:relay-device"}, Hostinfo: (&tailcfg.Hostinfo{Hostname: "rd-u9-dev9"}).View()}},
		"100.64.0.5": {Node: &tailcfg.Node{Name: "carol."}, UserProfile: &tailcfg.UserProfile{LoginName: "carol@example.com", DisplayName: "Carol"}},
	})
	p.SetUsers(users)
	p.SetRoutes(map[string]Route{
		"owners.ts.net": {Backends: []netip.AddrPort{be}, Allow: []string{"group:owner"}, UserHeader: "Remote-User"},
		"bob.ts.net":    {Backends: []netip.AddrPort{be}, Allow: []string{"user:bob@example.com"}},
		"open.ts.net":   {Backends: []netip.AddrPort{be}},
	})
	front := httptest.NewServer(p)
	defer front.Close()

	do := func(host, xff string) int {
		t.Helper()
		got = nil
		req, _ := http.NewRequest("GET", front.URL+"/", nil)
		req.Host = host
		req.Header.Set("X-Forwarded-For", xff)
		req.Header.Set("Remote-User", "mallory")
		req.Header.Set("Tailscale-User-Login", "mallory")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	check := func(name string, want map[string]string) {
		t.Helper()
		for k, v := range want {
			if g := got.Header.Get(k); g != v {
				t.Errorf("%s: %s = %q, want %q", name, k, g, v)
			}
		}
	}

	// Alice's laptop and her relayed device both resolve to her.
	aliceHdrs := map[string]string{
		HeaderUser: "alice@example.com", HeaderGroups: "owner,family", HeaderName: "=?utf-8?q?Alice_=C3=96?=",
		"Tailscale-User-Login": "alice@example.com", "Remote-User": "alice@example.com",
	}
	if c := do("owners.ts.net", "100.64.0.1"); c != 200 {
		t.Fatalf("alice laptop: %d", c)
	}
	check("alice laptop", aliceHdrs)
	if c := do("owners.ts.net", "100.64.0.3"); c != 200 {
		t.Fatalf("alice relayed: %d", c)
	}
	check("alice relayed", aliceHdrs)
	check("alice relayed", map[string]string{HeaderKind: "relayed", HeaderRelayUser: "u1b", HeaderRelayDevice: "DEV1"})

	// Bob (relayed, no groups) isn't an owner but matches user:.
	if c := do("owners.ts.net", "100.64.0.6"); c != 403 {
		t.Errorf("bob on owners: %d", c)
	}
	if c := do("bob.ts.net", "100.64.0.6"); c != 200 {
		t.Errorf("bob on bob: %d", c)
	}
	check("bob", map[string]string{HeaderUser: "bob@example.com", HeaderGroups: "", HeaderName: ""})

	// An unknown relayed device has no person; spoofed headers are gone.
	if c := do("open.ts.net", "100.64.0.8"); c != 200 {
		t.Fatalf("unknown relayed: %d", c)
	}
	check("unknown relayed", map[string]string{HeaderUser: "", "Tailscale-User-Login": "", "Remote-User": "mallory", HeaderRelayUser: "u9"})

	// A user device not in Users is still that Tailscale user.
	if c := do("open.ts.net", "100.64.0.5"); c != 200 {
		t.Fatalf("carol: %d", c)
	}
	check("carol", map[string]string{HeaderUser: "carol@example.com", HeaderName: "Carol", HeaderGroups: ""})
	if c := do("owners.ts.net", "100.64.0.5"); c != 403 {
		t.Errorf("carol on owners: %d", c)
	}
}

func TestParseUsersErrors(t *testing.T) {
	for name, in := range map[string]string{
		"dup relay":     "users:\n  a@x: {relayUsers: [u1]}\n  b@x: {relayUsers: [u1]}\n",
		"unknown field": "users:\n  a@x: {role: owner}\n",
		"bad group":     "users:\n  a@x: {groups: [\"a,b\"]}\n",
	} {
		if _, err := ParseUsers([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if u, err := ParseUsers([]byte("users:\n  a@x:\n")); err != nil || u.lookup("a@x", "") == nil {
		t.Errorf("bare user: %v", err)
	}
}
