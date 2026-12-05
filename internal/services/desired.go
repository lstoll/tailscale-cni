// Package services hosts Tailscale Services for Kubernetes Services.
//
// A LoadBalancer Service with our loadBalancerClass is published as a
// Tailscale Service (svc:<name>, or the name in the service-name
// annotation). Each node advertises it while it has a ready local endpoint,
// and DNATs the Service's VIP to those local pods. Tailscale spreads clients
// across the advertising nodes, so readiness decides which nodes serve.
package services

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/lstoll/tailscale-cni/internal/firewall"
	"github.com/lstoll/tailscale-cni/internal/svcproxy"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"tailscale.com/tailcfg"
)

const (
	// DefaultLoadBalancerClass marks a Service to be published as a Tailscale Service.
	DefaultLoadBalancerClass = "tailscale-cni/service"
	// AnnotationServiceName overrides the Tailscale Service name (default "svc:<name>").
	AnnotationServiceName = "tailscale-cni/service-name"
	// AnnotationTailnetOnly set to "false" leaves the Service's pod ports
	// reachable from the cluster too. By default they only accept traffic
	// that came through the Tailscale Service.
	AnnotationTailnetOnly = "tailscale-cni/tailnet-only"
	// AnnotationMode picks how the Service is served. "tun" (the default)
	// DNATs the VIP's ports to the pods. "https" has tailscaled terminate TLS
	// on 443 with a certificate for the Service's MagicDNS name and proxy
	// HTTP to the pods via the driver, which adds caller identity headers.
	// An https Service must have exactly one TCP port, the pods' plain HTTP
	// port.
	AnnotationMode = "tailscale-cni/mode"
	// AnnotationHTTPSPaths limits an https-mode Service to a comma-separated
	// list of path prefixes, e.g. "/pub". tailscaled 404s anything else.
	AnnotationHTTPSPaths = "tailscale-cni/https-paths"
	// AnnotationAllow limits an https-mode Service to callers matching a
	// comma-separated list of selectors: user:<login>, relay-user:<id>,
	// tag:<name>. Others get a 403 from the driver's proxy. Unset allows
	// everyone the ACL lets connect.
	AnnotationAllow = "tailscale-cni/allow"
	// AnnotationUserHeader names another header to put the caller's login
	// in for an https-mode Service, e.g. Remote-User, for apps that take the
	// user from a header of their choosing. The client's copy is removed.
	AnnotationUserHeader = "tailscale-cni/user-header"

	ModeTun   = "tun"
	ModeHTTPS = "https"
)

// Port is one Service port and the local pods serving it.
type Port struct {
	Proto    firewall.Proto
	Port     uint16
	Backends []netip.AddrPort // sorted
}

// Hosted is a Tailscale Service this node should host.
type Hosted struct {
	Service *corev1.Service
	Name    tailcfg.ServiceName
	Ports   []Port // only ports with at least one local backend
	// HTTPS is set for https mode. Ports then has exactly one TCP port.
	HTTPS bool
	// Paths are the path prefixes an https Service is limited to, if any.
	Paths []string
	// Allow are the caller selectors an https Service is limited to, if any.
	Allow []string
	// UserHeader is an extra header for the caller's login, if any.
	UserHeader string
}

// Plan is what this node should do for the cluster's Tailscale Services.
type Plan struct {
	// Local are the Services to host here: those with ready endpoints on this node.
	Local []Hosted
	// Managed is every Tailscale Service name claimed by a Service with our
	// class anywhere in the cluster, so names no longer wanted here can be
	// withdrawn.
	Managed []tailcfg.ServiceName
	// TailnetOnly are the pod ports on this node that only accept traffic
	// through a Tailscale Service: every local endpoint of every Service
	// with our class, ready or not, unless the Service opts out.
	TailnetOnly []firewall.PortKey
}

// Desired works out the Plan for node.
func Desired(svcs []*corev1.Service, epSlices []*discoveryv1.EndpointSlice, class, node string) Plan {
	var plan Plan
	slicesFor := make(map[string][]*discoveryv1.EndpointSlice)
	for _, s := range epSlices {
		if s.AddressType != discoveryv1.AddressTypeIPv4 {
			continue
		}
		owner := s.Labels[discoveryv1.LabelServiceName]
		if owner == "" {
			continue
		}
		k := s.Namespace + "/" + owner
		slicesFor[k] = append(slicesFor[k], s)
	}

	byName := make(map[tailcfg.ServiceName][]*corev1.Service)
	for _, svc := range svcs {
		if !isOurs(svc, class) {
			continue
		}
		if svc.Annotations[AnnotationTailnetOnly] != "false" {
			for _, p := range localPorts(svc, slicesFor[svc.Namespace+"/"+svc.Name], node, false) {
				for _, be := range p.Backends {
					plan.TailnetOnly = append(plan.TailnetOnly, firewall.PortKey{Addr: be.Addr(), Proto: p.Proto, Port: be.Port()})
				}
			}
		}
		name, err := ServiceName(svc)
		if err != nil {
			log.Printf("services: %s/%s: %v", svc.Namespace, svc.Name, err)
			continue
		}
		byName[name] = append(byName[name], svc)
	}

	for name, claimants := range byName {
		plan.Managed = append(plan.Managed, name)
		if len(claimants) > 1 {
			var ids []string
			for _, s := range claimants {
				ids = append(ids, s.Namespace+"/"+s.Name)
			}
			slices.Sort(ids)
			log.Printf("services: %s claimed by more than one Service (%s), hosting none of them", name, strings.Join(ids, ", "))
			continue
		}
		svc := claimants[0]
		https, paths, allow, err := httpsMode(svc)
		if err != nil {
			log.Printf("services: %s/%s: %v", svc.Namespace, svc.Name, err)
			continue
		}
		userHeader, err := userHeaderOf(svc, https)
		if err != nil {
			log.Printf("services: %s/%s: %v", svc.Namespace, svc.Name, err)
			continue
		}
		ports := localPorts(svc, slicesFor[svc.Namespace+"/"+svc.Name], node, true)
		if len(ports) > 0 {
			plan.Local = append(plan.Local, Hosted{Service: svc, Name: name, Ports: ports, HTTPS: https, Paths: paths, Allow: allow, UserHeader: userHeader})
		}
	}
	slices.SortFunc(plan.Local, func(a, b Hosted) int { return strings.Compare(string(a.Name), string(b.Name)) })
	slices.Sort(plan.Managed)
	return plan
}

func isOurs(svc *corev1.Service, class string) bool {
	return svc.Spec.Type == corev1.ServiceTypeLoadBalancer &&
		svc.Spec.LoadBalancerClass != nil && *svc.Spec.LoadBalancerClass == class
}

// httpsMode reports whether svc is in https mode, and the paths and callers
// it's limited to, and checks it can be.
func httpsMode(svc *corev1.Service) (https bool, paths, allow []string, err error) {
	switch m := svc.Annotations[AnnotationMode]; m {
	case "", ModeTun:
		for _, a := range []string{AnnotationHTTPSPaths, AnnotationAllow} {
			if _, ok := svc.Annotations[a]; ok {
				return false, nil, nil, fmt.Errorf("%s needs %s: %s", a, AnnotationMode, ModeHTTPS)
			}
		}
		return false, nil, nil, nil
	case ModeHTTPS:
		if len(svc.Spec.Ports) != 1 || (svc.Spec.Ports[0].Protocol != "" && svc.Spec.Ports[0].Protocol != corev1.ProtocolTCP) {
			return false, nil, nil, fmt.Errorf("%s mode needs exactly one TCP port", m)
		}
		for _, a := range strings.Split(svc.Annotations[AnnotationAllow], ",") {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			if err := svcproxy.ParseSelector(a); err != nil {
				return false, nil, nil, fmt.Errorf("%s: %w", AnnotationAllow, err)
			}
			allow = append(allow, a)
		}
		if _, ok := svc.Annotations[AnnotationAllow]; ok && len(allow) == 0 {
			// An empty allow would mean "everyone"; refuse rather than
			// silently open up a Service someone meant to lock down.
			return false, nil, nil, fmt.Errorf("%s is set but empty", AnnotationAllow)
		}
		for _, p := range strings.Split(svc.Annotations[AnnotationHTTPSPaths], ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !strings.HasPrefix(p, "/") || p == "/" {
				return false, nil, nil, fmt.Errorf("%s: %q must be a path prefix like /pub", AnnotationHTTPSPaths, p)
			}
			paths = append(paths, strings.TrimSuffix(p, "/"))
		}
		slices.Sort(paths)
		return true, slices.Compact(paths), allow, nil
	default:
		return false, nil, nil, fmt.Errorf("unknown %s %q", AnnotationMode, m)
	}
}

// userHeaderOf returns the Service's extra user header, checking it's a
// plain header name that doesn't clash with ones the proxy or tailscaled set.
func userHeaderOf(svc *corev1.Service, https bool) (string, error) {
	h, ok := svc.Annotations[AnnotationUserHeader]
	if !ok {
		return "", nil
	}
	if !https {
		return "", fmt.Errorf("%s needs %s: %s", AnnotationUserHeader, AnnotationMode, ModeHTTPS)
	}
	h = http.CanonicalHeaderKey(strings.TrimSpace(h))
	valid := h != ""
	for _, c := range h {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			valid = false
		}
	}
	reserved := strings.HasPrefix(h, svcproxy.HeaderPrefix) || strings.HasPrefix(h, "Tailscale-") || strings.HasPrefix(h, "X-Forwarded-") ||
		slices.Contains([]string{"Host", "Authorization", "Cookie", "Connection", "Content-Length", "Content-Type", "Transfer-Encoding", "Forwarded"}, h)
	if !valid || reserved {
		return "", fmt.Errorf("%s: %q isn't a header the proxy can set", AnnotationUserHeader, h)
	}
	return h, nil
}

// ServiceName returns the Tailscale Service name for svc.
func ServiceName(svc *corev1.Service) (tailcfg.ServiceName, error) {
	n := svc.Annotations[AnnotationServiceName]
	if n == "" {
		n = svc.Name
	}
	if !strings.HasPrefix(n, "svc:") {
		n = "svc:" + n
	}
	sn := tailcfg.ServiceName(n)
	if err := sn.Validate(); err != nil {
		return "", fmt.Errorf("invalid Tailscale Service name: %w", err)
	}
	return sn, nil
}

// localPorts maps each TCP/UDP Service port to the endpoints on node, only
// ready ones if readyOnly. Target ports come from the EndpointSlice, which
// has named ports resolved.
func localPorts(svc *corev1.Service, epSlices []*discoveryv1.EndpointSlice, node string, readyOnly bool) []Port {
	var out []Port
	for _, sp := range svc.Spec.Ports {
		proto, ok := toProto(sp.Protocol)
		if !ok {
			continue
		}
		var be []netip.AddrPort
		for _, s := range epSlices {
			target, ok := slicePort(s, sp)
			if !ok {
				continue
			}
			for _, ep := range s.Endpoints {
				if ep.NodeName == nil || *ep.NodeName != node {
					continue
				}
				if readyOnly && ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
					continue
				}
				for _, a := range ep.Addresses {
					ip, err := netip.ParseAddr(a)
					if err != nil || !ip.Is4() {
						continue
					}
					be = append(be, netip.AddrPortFrom(ip, target))
				}
			}
		}
		if len(be) == 0 {
			continue
		}
		slices.SortFunc(be, netip.AddrPort.Compare)
		out = append(out, Port{Proto: proto, Port: uint16(sp.Port), Backends: slices.Compact(be)})
	}
	return out
}

func slicePort(s *discoveryv1.EndpointSlice, sp corev1.ServicePort) (uint16, bool) {
	for _, p := range s.Ports {
		name := ""
		if p.Name != nil {
			name = *p.Name
		}
		proto := corev1.ProtocolTCP
		if p.Protocol != nil {
			proto = *p.Protocol
		}
		if name == sp.Name && proto == sp.Protocol && p.Port != nil && *p.Port > 0 && *p.Port <= 65535 {
			return uint16(*p.Port), true
		}
	}
	return 0, false
}

func toProto(p corev1.Protocol) (firewall.Proto, bool) {
	switch p {
	case corev1.ProtocolTCP, "":
		return firewall.ProtoTCP, true
	case corev1.ProtocolUDP:
		return firewall.ProtoUDP, true
	}
	return 0, false
}
