package tailscale

import (
	"testing"

	"tailscale.com/ipn"
)

func TestServiceConfig(t *testing.T) {
	const px = "http://127.0.0.1:9180"
	all := serviceConfig(ServiceSpec{Name: "svc:web", HTTPS: true}, "tail1234.ts.net", px)
	if h := all.Web["web.tail1234.ts.net:443"].Handlers; len(h) != 1 || h["/"].Proxy != px {
		t.Errorf("all paths: handlers %+v", h)
	}
	some := serviceConfig(ServiceSpec{Name: "svc:web", HTTPS: true, Paths: []string{"/pub", "/api"}}, "tail1234.ts.net", px)
	h := some.Web["web.tail1234.ts.net:443"].Handlers
	if len(h) != 2 || h["/pub"].Proxy != px+"/pub" || h["/api"].Proxy != px+"/api" {
		t.Errorf("paths: handlers %+v", h)
	}
	if !some.TCP[443].HTTPS || !some.TCP[80].HTTP {
		t.Errorf("ports %+v", some.TCP)
	}
	if h := some.Web["web.tail1234.ts.net:80"].Handlers; len(h) != 1 || h["/"].Redirect != "301:https://${HOST}${REQUEST_URI}" {
		t.Errorf("port 80: handlers %+v", h)
	}
	// An entry from before the port 80 redirect is still ours to replace.
	old := serviceConfig(ServiceSpec{Name: "svc:web", HTTPS: true}, "tail1234.ts.net", px)
	delete(old.TCP, 80)
	delete(old.Web, "web.tail1234.ts.net:80")

	for name, tc := range map[string]struct {
		cfg  *ipn.ServiceConfig
		ours bool
	}{
		"tun":    {serviceConfig(ServiceSpec{Name: "svc:web"}, "", px), true},
		"https":  {all, true},
		"pre-80": {old, true},
		"80 proxied": {&ipn.ServiceConfig{
			TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 80: {HTTP: true}},
			Web: map[ipn.HostPort]*ipn.WebServerConfig{
				"web.tail1234.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: px}}},
				"web.tail1234.ts.net:80":  {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:3000"}}},
			},
		}, false},
		"paths":     {some, true},
		"other url": {serviceConfig(ServiceSpec{Name: "svc:web", HTTPS: true}, "tail1234.ts.net", "http://127.0.0.1:3000"), false},
		"hand-made": {&ipn.ServiceConfig{
			TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
			Web: map[ipn.HostPort]*ipn.WebServerConfig{"web.tail1234.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: px}, "/static": {Path: "/srv"}}}},
		}, false},
		"tcp fwd": {&ipn.ServiceConfig{TCP: map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "127.0.0.1:443"}}}, false},
		"nil":     {nil, false},
	} {
		if got := isOurs(tc.cfg, px); got != tc.ours {
			t.Errorf("%s: isOurs = %v, want %v", name, got, tc.ours)
		}
	}
}
