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
	p.SetRoutes(map[string][]netip.AddrPort{"Web.tail1234.ts.net": {be}})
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
	} {
		if c := do(tc.host, tc.xff, nil); c != tc.code || got != nil {
			t.Errorf("%s: status %d, reached backend %v; want %d", tc.name, c, got != nil, tc.code)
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
