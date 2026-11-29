// Package firewall manages the tailscale-cni nftables table on the node.
//
// It does two things:
//
//   - NAT: traffic from our pods to other pods keeps its pod IP. Everything
//     else leaving the node (internet, or non-cluster tailnet devices) is
//     masqueraded as the node, so the pod network looks like a private network
//     behind the host.
//   - Ingress isolation (optional): traffic entering the pod bridge from
//     outside the node is dropped unless it comes from another pod, another
//     cluster node, an allowlisted CIDR, is a reply to a connection a pod
//     started, or was DNAT'd by a Service/hostPort (kube-proxy, portmap).
//   - Tailscale Services: traffic arriving from the tailnet for a Tailscale
//     Service VIP this node hosts is DNAT'd to the local pods backing it, and
//     the connection is marked. Ports backing a Tailscale Service are
//     tailnet-only: anything reaching them without the mark is dropped.
//   - Anti-spoofing: traffic from pods must have a source in this node's pod
//     CIDR, so a pod can't pose as a tailnet client.
package firewall

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sync"
)

// Config is the static part of the firewall setup.
type Config struct {
	ClusterCIDR    netip.Prefix // all pod CIDRs in the cluster
	Bridge         string       // pod bridge, e.g. cni0
	TailscaleIface string       // e.g. tailscale0

	// IngressIsolation drops traffic into pods from outside the cluster.
	IngressIsolation bool
	// AllowedSources may reach pods from any interface when isolation is on.
	AllowedSources []netip.Prefix
}

// Proto is an IP protocol number for a Service port.
type Proto uint8

const (
	ProtoTCP Proto = 6
	ProtoUDP Proto = 17
)

func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	}
	return fmt.Sprintf("proto(%d)", uint8(p))
}

// ServiceDNAT sends traffic from the tailnet for one Tailscale Service VIP
// and port to local pods, spread randomly across Backends.
type ServiceDNAT struct {
	VIP      netip.Addr
	Proto    Proto
	Port     uint16
	Backends []netip.AddrPort
}

// PortKey is one pod address, protocol and port.
type PortKey struct {
	Addr  netip.Addr
	Proto Proto
	Port  uint16
}

func (a PortKey) compare(b PortKey) int {
	if c := a.Addr.Compare(b.Addr); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Proto, b.Proto); c != 0 {
		return c
	}
	return cmp.Compare(a.Port, b.Port)
}

func (a ServiceDNAT) compare(b ServiceDNAT) int {
	if c := a.VIP.Compare(b.VIP); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Proto, b.Proto); c != 0 {
		return c
	}
	return cmp.Compare(a.Port, b.Port)
}

func (a ServiceDNAT) equal(b ServiceDNAT) bool {
	return a.compare(b) == 0 && slices.Equal(a.Backends, b.Backends)
}

// state is everything the table is built from.
type state struct {
	Config
	PodCIDR        netip.Prefix  // this node's pod CIDR
	ClusterNodeIPs []netip.Addr  // other cluster nodes' Tailscale IPs, sorted
	Services       []ServiceDNAT // sorted, IPv4 only, each with >= 1 backend
	TailnetOnly    []PortKey     // sorted, IPv4 only
}

// Manager applies the firewall table and skips work when nothing changed.
// The table is only written once the node's pod CIDR is known.
type Manager struct {
	mu      sync.Mutex
	desired state
	applied *state
}

// NewManager returns a Manager for the given static config.
func NewManager(cfg Config) (*Manager, error) {
	if !cfg.ClusterCIDR.IsValid() || !cfg.ClusterCIDR.Addr().Is4() {
		return nil, fmt.Errorf("firewall: cluster CIDR must be a valid IPv4 prefix")
	}
	for _, p := range cfg.AllowedSources {
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("firewall: allowed source %s must be IPv4", p)
		}
	}
	cfg.ClusterCIDR = cfg.ClusterCIDR.Masked()
	return &Manager{desired: state{Config: cfg}}, nil
}

// SetPodCIDR sets this node's pod CIDR and applies the table if it changed.
func (m *Manager) SetPodCIDR(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() {
		return fmt.Errorf("firewall: pod CIDR must be a valid IPv4 prefix")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.desired.PodCIDR = p.Masked()
	return m.applyLocked()
}

// SetClusterNodeIPs sets the other cluster nodes' Tailscale IPs and applies
// the table if they changed.
func (m *Manager) SetClusterNodeIPs(ips []netip.Addr) error {
	ips = slices.Clone(ips)
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.desired.ClusterNodeIPs = ips
	return m.applyLocked()
}

// SetServices sets the Tailscale Service DNAT entries and the tailnet-only
// pod ports, and applies the table if they changed. Non-IPv4 addresses are
// ignored, as are DNAT entries with no backends.
//
// tailnetOnly should cover every local pod backing a Tailscale Service, ready
// or not, so a pod that's still starting isn't open to the cluster.
func (m *Manager) SetServices(svcs []ServiceDNAT, tailnetOnly []PortKey) error {
	var out []ServiceDNAT
	for _, s := range svcs {
		if !s.VIP.Is4() || s.Port == 0 || (s.Proto != ProtoTCP && s.Proto != ProtoUDP) {
			continue
		}
		var be []netip.AddrPort
		for _, b := range s.Backends {
			if b.Addr().Is4() && b.Port() != 0 {
				be = append(be, b)
			}
		}
		slices.SortFunc(be, netip.AddrPort.Compare)
		be = slices.Compact(be)
		if len(be) == 0 {
			continue
		}
		s.Backends = be
		out = append(out, s)
	}
	slices.SortFunc(out, ServiceDNAT.compare)
	out = slices.CompactFunc(out, func(a, b ServiceDNAT) bool { return a.compare(b) == 0 })

	var only []PortKey
	for _, k := range tailnetOnly {
		if k.Addr.Is4() && k.Port != 0 && (k.Proto == ProtoTCP || k.Proto == ProtoUDP) {
			only = append(only, k)
		}
	}
	slices.SortFunc(only, PortKey.compare)
	only = slices.Compact(only)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.desired.Services = out
	m.desired.TailnetOnly = only
	return m.applyLocked()
}

func (m *Manager) applyLocked() error {
	if !m.desired.PodCIDR.IsValid() {
		return nil // not ready yet
	}
	if m.applied != nil && m.applied.equal(&m.desired) {
		return nil
	}
	if err := apply(&m.desired); err != nil {
		return err
	}
	s := m.desired
	s.ClusterNodeIPs = slices.Clone(s.ClusterNodeIPs)
	s.AllowedSources = slices.Clone(s.AllowedSources)
	s.Services = slices.Clone(s.Services)
	s.TailnetOnly = slices.Clone(s.TailnetOnly)
	m.applied = &s
	return nil
}

func (s *state) equal(o *state) bool {
	return s.ClusterCIDR == o.ClusterCIDR &&
		s.Bridge == o.Bridge &&
		s.TailscaleIface == o.TailscaleIface &&
		s.IngressIsolation == o.IngressIsolation &&
		slices.Equal(s.AllowedSources, o.AllowedSources) &&
		s.PodCIDR == o.PodCIDR &&
		slices.Equal(s.ClusterNodeIPs, o.ClusterNodeIPs) &&
		slices.EqualFunc(s.Services, o.Services, ServiceDNAT.equal) &&
		slices.Equal(s.TailnetOnly, o.TailnetOnly)
}
