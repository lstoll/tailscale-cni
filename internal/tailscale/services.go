package tailscale

import (
	"context"
	"log"
	"net/netip"
	"slices"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// SyncServices makes this node host exactly the Tailscale Services in want,
// out of those in owned (the ones this driver is responsible for). Each
// wanted Service gets a Tun-mode serve config entry, so tailscaled hands VIP
// traffic to the host's network stack for our DNAT, and is added to the
// AdvertiseServices pref. Owned Services not in want are withdrawn. Anything
// else in the serve config or prefs, e.g. from `tailscale serve`, is left
// alone.
//
// Adds write the serve config before advertising, and removals withdraw the
// advertisement before deleting the serve config, so tailscaled never
// advertises a Service it has no config for.
//
// A wanted Service whose serve config entry has other handlers (someone ran
// `tailscale serve --service` by hand) is skipped and logged.
func (c *Client) SyncServices(ctx context.Context, want []tailcfg.ServiceName, owned map[tailcfg.ServiceName]bool) error {
	sc, err := c.lc.GetServeConfig(ctx)
	if err != nil {
		return err
	}
	added := false
	want = slices.DeleteFunc(slices.Clone(want), func(n tailcfg.ServiceName) bool {
		if cur := sc.Services[n]; cur != nil && !isTunOnly(cur) {
			log.Printf("tailscale: serve config for %s has non-Tun handlers; not ours to replace, skipping", n)
			return true
		}
		return false
	})
	wantSet := make(map[tailcfg.ServiceName]bool, len(want))
	for _, n := range want {
		wantSet[n] = true
	}
	for _, n := range want {
		if sc.Services[n] == nil {
			if sc.Services == nil {
				sc.Services = make(map[tailcfg.ServiceName]*ipn.ServiceConfig)
			}
			sc.Services[n] = &ipn.ServiceConfig{Tun: true}
			added = true
		}
	}
	if added {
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
	for _, n := range want {
		if !slices.Contains(adv, n.String()) {
			adv = append(adv, n.String())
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
		if owned[n] && !wantSet[n] && isTunOnly(cfg) {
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

func isTunOnly(c *ipn.ServiceConfig) bool {
	return c != nil && c.Tun && len(c.TCP) == 0 && len(c.Web) == 0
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
