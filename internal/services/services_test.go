package services

import (
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/lstoll/tailscale-cni/internal/firewall"
	"github.com/lstoll/tailscale-cni/internal/svcproxy"
	"github.com/lstoll/tailscale-cni/internal/tailscale"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

const node = "node-a"

func ptr[T any](v T) *T { return &v }

func lbService(ns, name string, ports ...corev1.ServicePort) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.ServiceSpec{
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: ptr(DefaultLoadBalancerClass),
			Ports:             ports,
		},
	}
}

func tcpPort(name string, port int32, target string) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Protocol: corev1.ProtocolTCP, Port: port, TargetPort: intstr.FromString(target)}
}

type ep struct {
	ip    string
	node  string
	ready bool
}

func slice(ns, svc string, ports []discoveryv1.EndpointPort, eps ...ep) *discoveryv1.EndpointSlice {
	s := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: svc + "-abc", Labels: map[string]string{discoveryv1.LabelServiceName: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       ports,
	}
	for _, e := range eps {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{
			Addresses:  []string{e.ip},
			NodeName:   ptr(e.node),
			Conditions: discoveryv1.EndpointConditions{Ready: ptr(e.ready)},
		})
	}
	return s
}

func slicePortTCP(name string, port int32) discoveryv1.EndpointPort {
	return discoveryv1.EndpointPort{Name: ptr(name), Protocol: ptr(corev1.ProtocolTCP), Port: ptr(port)}
}

func TestDesired(t *testing.T) {
	web := lbService("default", "web", tcpPort("http", 80, "http"), tcpPort("metrics", 9090, "metrics"))
	notOurs := lbService("default", "other", tcpPort("", 80, "80"))
	notOurs.Spec.LoadBalancerClass = ptr("something/else")
	renamed := lbService("apps", "api", tcpPort("", 443, "8443"))
	renamed.Annotations = map[string]string{AnnotationServiceName: "svc:public-api"}
	remoteOnly := lbService("default", "remote", tcpPort("", 80, "80"))
	dupA := lbService("a", "dup", tcpPort("", 80, "80"))
	dupB := lbService("b", "dup", tcpPort("", 80, "80"))

	eps := []*discoveryv1.EndpointSlice{
		slice("default", "web", []discoveryv1.EndpointPort{slicePortTCP("http", 8080)},
			ep{"10.42.1.5", node, true},
			ep{"10.42.1.6", node, false}, // not ready
			ep{"10.42.2.5", "node-b", true},
		),
		// The metrics port has no local endpoints.
		slice("default", "web-metrics", nil),
		slice("apps", "api", []discoveryv1.EndpointPort{slicePortTCP("", 8443)}, ep{"10.42.1.9", node, true}),
		slice("default", "remote", []discoveryv1.EndpointPort{slicePortTCP("", 80)}, ep{"10.42.2.9", "node-b", true}),
		slice("a", "dup", []discoveryv1.EndpointPort{slicePortTCP("", 80)}, ep{"10.42.1.10", node, true}),
		slice("b", "dup", []discoveryv1.EndpointPort{slicePortTCP("", 80)}, ep{"10.42.1.11", node, true}),
	}

	shared := lbService("default", "shared", tcpPort("", 80, "80"))
	shared.Annotations = map[string]string{AnnotationTailnetOnly: "false"}
	eps = append(eps, slice("default", "shared", []discoveryv1.EndpointPort{slicePortTCP("", 80)}, ep{"10.42.1.12", node, true}))

	plan := Desired([]*corev1.Service{web, notOurs, renamed, remoteOnly, dupA, dupB, shared}, eps, DefaultLoadBalancerClass, node)
	local, managed := plan.Local, plan.Managed

	wantManaged := []tailcfg.ServiceName{"svc:dup", "svc:public-api", "svc:remote", "svc:shared", "svc:web"}
	if !slices.Equal(managed, wantManaged) {
		t.Errorf("managed = %v, want %v", managed, wantManaged)
	}
	var names []tailcfg.ServiceName
	for _, h := range local {
		names = append(names, h.Name)
	}
	if want := []tailcfg.ServiceName{"svc:public-api", "svc:shared", "svc:web"}; !slices.Equal(names, want) {
		t.Fatalf("local = %v, want %v", names, want)
	}
	wantWeb := []Port{{Proto: firewall.ProtoTCP, Port: 80, Backends: []netip.AddrPort{netip.MustParseAddrPort("10.42.1.5:8080")}}}
	if !portsEqual(local[2].Ports, wantWeb) {
		t.Errorf("web ports = %+v, want %+v", local[2].Ports, wantWeb)
	}

	// Locked: all local endpoints of our Services, ready or not, including
	// ones not hosted (the duplicates), but not the opted-out Service.
	tcp := func(ip string, port uint16) firewall.PortKey {
		return firewall.PortKey{Addr: netip.MustParseAddr(ip), Proto: firewall.ProtoTCP, Port: port}
	}
	wantOnly := []firewall.PortKey{
		tcp("10.42.1.5", 8080), tcp("10.42.1.6", 8080), // web, incl. not ready
		tcp("10.42.1.9", 8443),                       // public-api
		tcp("10.42.1.10", 80), tcp("10.42.1.11", 80), // dup a/b
	}
	got := slices.Clone(plan.TailnetOnly)
	cmpKey := func(a, b firewall.PortKey) int {
		if c := a.Addr.Compare(b.Addr); c != 0 {
			return c
		}
		return int(a.Port) - int(b.Port)
	}
	slices.SortFunc(got, cmpKey)
	slices.SortFunc(wantOnly, cmpKey)
	if !slices.Equal(got, wantOnly) {
		t.Errorf("tailnet-only = %v, want %v", got, wantOnly)
	}
}

func portsEqual(a, b []Port) bool {
	return slices.EqualFunc(a, b, func(x, y Port) bool {
		return x.Proto == y.Proto && x.Port == y.Port && slices.Equal(x.Backends, y.Backends)
	})
}

type fakeTS struct {
	st     *ipnstate.Status
	hosted []tailscale.ServiceSpec
	owned  map[tailcfg.ServiceName]bool
}

func (f *fakeTS) Status(context.Context) (*ipnstate.Status, error) { return f.st, nil }
func (f *fakeTS) SyncServices(_ context.Context, want []tailscale.ServiceSpec, owned map[tailcfg.ServiceName]bool, proxyURL string) error {
	f.hosted, f.owned = slices.Clone(want), owned
	return nil
}

type fakeProxy struct{ routes map[string]svcproxy.Route }

func (f *fakeProxy) SetRoutes(r map[string]svcproxy.Route) { f.routes = r }

type fakeFW struct {
	svcs []firewall.ServiceDNAT
	only []firewall.PortKey
}

func (f *fakeFW) SetServices(s []firewall.ServiceDNAT, only []firewall.PortKey) error {
	f.svcs, f.only = s, only
	return nil
}

func statusWithVIPs(t *testing.T, m tailcfg.ServiceIPMappings) *ipnstate.Status {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return &ipnstate.Status{
		Self:           &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{nodecap.ServiceHost: {tailcfg.RawMessage(raw)}}},
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "tail1234.ts.net"},
	}
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	web := lbService("default", "web", tcpPort("", 80, "8080"))
	pending := lbService("default", "pending", tcpPort("", 80, "8080"))
	app := lbService("default", "app", tcpPort("", 80, "8080"))
	app.Annotations = map[string]string{AnnotationMode: ModeHTTPS, AnnotationHTTPSPaths: "/pub/, /api", AnnotationAllow: "user:alice@example.com, relay-user:u1"}
	eps := []*discoveryv1.EndpointSlice{
		slice("default", "web", []discoveryv1.EndpointPort{slicePortTCP("", 8080)}, ep{"10.42.1.5", node, true}),
		slice("default", "pending", []discoveryv1.EndpointPort{slicePortTCP("", 8080)}, ep{"10.42.1.6", node, true}),
		slice("default", "app", []discoveryv1.EndpointPort{slicePortTCP("", 8080)}, ep{"10.42.1.7", node, true}),
	}
	svcs := []*corev1.Service{web, pending, app}
	kube := fake.NewClientset(web, pending, app)
	ts := &fakeTS{st: statusWithVIPs(t, tailcfg.ServiceIPMappings{
		"svc:web": {netip.MustParseAddr("100.100.1.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
		"svc:app": {netip.MustParseAddr("100.100.1.2")},
	})}
	fw := &fakeFW{}
	px := &fakeProxy{}
	c := New(kube, ts, fw, px, "http://127.0.0.1:9180", DefaultLoadBalancerClass, node)

	if err := c.Reconcile(ctx, svcs, eps); err != nil {
		t.Fatal(err)
	}
	if want := []tailscale.ServiceSpec{{Name: "svc:app", HTTPS: true, Paths: []string{"/api", "/pub"}}, {Name: "svc:pending"}, {Name: "svc:web"}}; !reflect.DeepEqual(ts.hosted, want) {
		t.Errorf("advertised %v, want %v", ts.hosted, want)
	}
	// The https Service is proxied, not DNATed.
	if want := map[string]svcproxy.Route{"app.tail1234.ts.net": {
		Backends: []netip.AddrPort{netip.MustParseAddrPort("10.42.1.7:8080")},
		Allow:    []string{"user:alice@example.com", "relay-user:u1"},
	}}; !reflect.DeepEqual(px.routes, want) {
		t.Errorf("proxy routes = %v, want %v", px.routes, want)
	}
	// Only the approved Service gets DNAT, and only its IPv4 VIP.
	wantFW := []firewall.ServiceDNAT{{
		VIP: netip.MustParseAddr("100.100.1.1"), Proto: firewall.ProtoTCP, Port: 80,
		Backends: []netip.AddrPort{netip.MustParseAddrPort("10.42.1.5:8080")},
	}}
	if !slices.EqualFunc(fw.svcs, wantFW, func(a, b firewall.ServiceDNAT) bool {
		return a.VIP == b.VIP && a.Proto == b.Proto && a.Port == b.Port && slices.Equal(a.Backends, b.Backends)
	}) {
		t.Errorf("firewall = %+v, want %+v", fw.svcs, wantFW)
	}
	// Ports are locked even before control approves the node as a host.
	if len(fw.only) != 3 {
		t.Errorf("tailnet-only = %v, want web, pending and app backends", fw.only)
	}
	got, err := kube.CoreV1().Services("default").Get(ctx, "web", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ing := got.Status.LoadBalancer.Ingress; len(ing) != 1 || ing[0].Hostname != "web.tail1234.ts.net" || ing[0].IP != "" {
		t.Errorf("web ingress = %+v", ing)
	}
	got, _ = kube.CoreV1().Services("default").Get(ctx, "pending", metav1.GetOptions{})
	if len(got.Status.LoadBalancer.Ingress) != 0 {
		t.Errorf("pending Service got status before approval: %+v", got.Status.LoadBalancer.Ingress)
	}

	// The web pod goes away: withdraw web, keep it owned so it's removed.
	eps[0] = slice("default", "web", []discoveryv1.EndpointPort{slicePortTCP("", 8080)})
	if err := c.Reconcile(ctx, svcs, eps); err != nil {
		t.Fatal(err)
	}
	if want := []tailscale.ServiceSpec{{Name: "svc:app", HTTPS: true, Paths: []string{"/api", "/pub"}}, {Name: "svc:pending"}}; !reflect.DeepEqual(ts.hosted, want) {
		t.Errorf("advertised %v, want %v", ts.hosted, want)
	}
	if !ts.owned["svc:web"] {
		t.Error("svc:web not in owned set, would never be withdrawn")
	}
	if len(fw.svcs) != 0 {
		t.Errorf("firewall still has %+v", fw.svcs)
	}
}

func TestUserHeaderOf(t *testing.T) {
	for h, want := range map[string]string{"remote-user": "Remote-User", " X-Email ": "X-Email", "X-Tailnet-User": "", "Tailscale-User-Login": "", "Host": "", "X-Forwarded-For": "", "a b": "", "": ""} {
		svc := lbService("default", "web", tcpPort("", 80, "8080"))
		svc.Annotations = map[string]string{AnnotationUserHeader: h}
		got, err := userHeaderOf(svc, true)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("%q: got %q, %v; want %q", h, got, err, want)
		}
	}
	svc := lbService("default", "web", tcpPort("", 80, "8080"))
	svc.Annotations = map[string]string{AnnotationUserHeader: "Remote-User"}
	if _, err := userHeaderOf(svc, false); err == nil {
		t.Error("user-header allowed in tun mode")
	}
}
