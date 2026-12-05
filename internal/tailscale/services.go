package tailscale

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/util/mak"
)

// ServiceSpec is a Tailscale Service this node should host.
type ServiceSpec struct {
	Name tailcfg.ServiceName
	// HTTPS makes tailscaled terminate TLS on 443 for the Service's MagicDNS
	// name and proxy to the driver's service proxy. Otherwise the Service is
	// in Tun mode: tailscaled hands VIP traffic to the host's network stack
	// for our DNAT.
	HTTPS bool
	// Paths limits an HTTPS Service to these path prefixes (e.g. "/pub",
	// which also covers "/pub/..."). tailscaled answers anything else with a
	// 404 without reaching the pod. Empty serves everything.
	Paths []string
}

// SyncServices makes this node host exactly the Tailscale Services in want,
// out of those in owned (the ones this driver is responsible for). Each
// wanted Service gets a serve config entry for its mode and is added to the
// AdvertiseServices pref. Owned Services not in want are withdrawn. Anything
// else in the serve config or prefs, e.g. from `tailscale serve`, is left
// alone. proxyURL is where https-mode Services are proxied to.
//
// Adds write the serve config before advertising, and removals withdraw the
// advertisement before deleting the serve config, so tailscaled never
// advertises a Service it has no config for.
//
// A wanted Service whose serve config entry isn't one we'd write (someone ran
// `tailscale serve --service` by hand) is skipped and logged.
func (c *Client) SyncServices(ctx context.Context, want []ServiceSpec, owned map[tailcfg.ServiceName]bool, proxyURL string) error {
	sc, err := c.lc.GetServeConfig(ctx)
	if err != nil {
		return err
	}
	want = slices.DeleteFunc(slices.Clone(want), func(s ServiceSpec) bool {
		if cur := sc.Services[s.Name]; cur != nil && !isOurs(cur, proxyURL) {
			log.Printf("tailscale: serve config for %s wasn't written by us; skipping", s.Name)
			return true
		}
		return false
	})
	wantSet := make(map[tailcfg.ServiceName]bool, len(want))
	var suffix string
	for _, s := range want {
		wantSet[s.Name] = true
		if s.HTTPS && suffix == "" {
			st, err := c.lc.StatusWithoutPeers(ctx)
			if err != nil {
				return err
			}
			if suffix = MagicDNSSuffix(st); suffix == "" {
				return fmt.Errorf("no MagicDNS suffix; can't serve https for %s", s.Name)
			}
		}
	}
	changed := false
	for _, s := range want {
		cfg := serviceConfig(s, suffix, proxyURL)
		if !reflect.DeepEqual(sc.Services[s.Name], cfg) {
			mak.Set(&sc.Services, s.Name, cfg)
			changed = true
		}
	}
	if changed {
		if err := c.lc.SetServeConfig(ctx, sc); err != nil {
			return err
		}
	}

	prefs, err := c.lc.GetPrefs(ctx)
	if err != nil {
		return err
	}
	var adv []string
	for _, s := range prefs.AdvertiseServices {
		n := tailcfg.ServiceName(s)
		if owned[n] && !wantSet[n] {
			continue
		}
		adv = append(adv, s)
	}
	for _, s := range want {
		if !slices.Contains(adv, s.Name.String()) {
			adv = append(adv, s.Name.String())
		}
	}
	if !slices.Equal(adv, prefs.AdvertiseServices) {
		if _, err := c.lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			AdvertiseServicesSet: true,
			Prefs:                ipn.Prefs{AdvertiseServices: adv},
		}); err != nil {
			return err
		}
	}

	sc, err = c.lc.GetServeConfig(ctx)
	if err != nil {
		return err
	}
	removed := false
	for n, cfg := range sc.Services {
		if owned[n] && !wantSet[n] && isOurs(cfg, proxyURL) {
			delete(sc.Services, n)
			removed = true
		}
	}
	if removed {
		if len(sc.Services) == 0 {
			sc.Services = nil
		}
		if err := c.lc.SetServeConfig(ctx, sc); err != nil {
			return err
		}
	}
	return nil
}

// httpsRedirect is the port 80 handler for HTTPS Services, so a browser that
// tries http:// first lands on https://.
const httpsRedirect = "301:https://${HOST}${REQUEST_URI}"

// serviceConfig is the serve config entry for s.
func serviceConfig(s ServiceSpec, suffix, proxyURL string) *ipn.ServiceConfig {
	if !s.HTTPS {
		return &ipn.ServiceConfig{Tun: true}
	}
	host := s.Name.WithoutPrefix() + "." + suffix
	handlers := map[string]*ipn.HTTPHandler{}
	if len(s.Paths) == 0 {
		handlers["/"] = &ipn.HTTPHandler{Proxy: proxyURL}
	}
	for _, p := range s.Paths {
		// tailscaled strips the mount point before proxying, so put it back
		// in the proxy URL: /pub -> proxyURL/pub, /pub/x -> proxyURL/pub/x.
		handlers[p] = &ipn.HTTPHandler{Proxy: proxyURL + p}
	}
	return &ipn.ServiceConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 80: {HTTP: true}},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			ipn.HostPort(host + ":443"): {Handlers: handlers},
			ipn.HostPort(host + ":80"):  {Handlers: map[string]*ipn.HTTPHandler{"/": {Redirect: httpsRedirect}}},
		},
	}
}

// isOurs reports whether cfg has the shape of an entry serviceConfig writes,
// now or in an earlier version: Tun only, or https on 443 with every handler
// proxying to proxyURL plus its mount point, optionally with port 80
// redirecting to https.
func isOurs(cfg *ipn.ServiceConfig, proxyURL string) bool {
	if cfg == nil {
		return false
	}
	if cfg.Tun {
		return len(cfg.TCP) == 0 && len(cfg.Web) == 0
	}
	if cfg.TCP[443] == nil || !cfg.TCP[443].HTTPS || len(cfg.Web) == 0 {
		return false
	}
	for port, h := range cfg.TCP {
		if port != 443 && (port != 80 || h == nil || !h.HTTP || h.HTTPS || h.TCPForward != "") {
			return false
		}
	}
	for hp, w := range cfg.Web {
		if len(w.Handlers) == 0 {
			return false
		}
		if strings.HasSuffix(string(hp), ":80") {
			h := w.Handlers["/"]
			if len(w.Handlers) != 1 || h == nil || h.Redirect != httpsRedirect {
				return false
			}
			continue
		}
		for mount, h := range w.Handlers {
			want := proxyURL + mount
			if mount == "/" {
				want = proxyURL
			}
			if h == nil || h.Proxy != want {
				return false
			}
		}
	}
	return true
}

// ServiceHostIPs returns the VIPs control has assigned to the Services this
// node is an approved host for. A Service this node advertises but isn't in
// the result is still waiting for approval.
func ServiceHostIPs(st *ipnstate.Status) map[tailcfg.ServiceName][]netip.Addr {
	if st == nil || st.Self == nil {
		return nil
	}
	m, err := tailcfg.UnmarshalNodeCapJSON[tailcfg.ServiceIPMappings](st.Self.CapMap, nodecap.ServiceHost)
	if err != nil || len(m) == 0 {
		return nil
	}
	return m[0]
}

// MagicDNSSuffix returns the tailnet's MagicDNS suffix, e.g. "tail1234.ts.net".
func MagicDNSSuffix(st *ipnstate.Status) string {
	if st == nil || st.CurrentTailnet == nil {
		return ""
	}
	return st.CurrentTailnet.MagicDNSSuffix
}
