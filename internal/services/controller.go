package services

import (
	"context"
	"log"
	"net/netip"
	"time"

	"github.com/lstoll/tailscale-cni/internal/firewall"
	"github.com/lstoll/tailscale-cni/internal/svcproxy"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/lstoll/tailscale-cni/internal/tailscale"
)

// Tailscale is the tailscaled side of hosting Services.
type Tailscale interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	SyncServices(ctx context.Context, want []tailscale.ServiceSpec, owned map[tailcfg.ServiceName]bool, proxyURL string) error
}

// Proxy is the host-side HTTP proxy https-mode Services are served through.
type Proxy interface {
	SetRoutes(routes map[string]svcproxy.Route)
}

// Firewall installs the VIP -> pod DNAT.
type Firewall interface {
	SetServices(dnat []firewall.ServiceDNAT, tailnetOnly []firewall.PortKey) error
}

// Controller hosts this node's share of the cluster's Tailscale Services.
type Controller struct {
	kube  kubernetes.Interface
	ts    Tailscale
	fw    Firewall
	proxy Proxy
	// proxyURL is where tailscaled reaches proxy.
	proxyURL string
	class    string
	node     string
	poll     time.Duration

	// owned is every Tailscale Service name this process has managed, so
	// ones whose Kubernetes Service was deleted still get withdrawn. A
	// Service deleted while the driver isn't running is left advertised.
	owned map[tailcfg.ServiceName]bool
	// waiting tracks Services we advertise without a VIP yet, to log once.
	waiting map[tailcfg.ServiceName]bool
}

// New returns a Controller for Services with loadBalancerClass class.
// https-mode Services are proxied by tailscaled to proxyURL, which serves
// proxy.
func New(kube kubernetes.Interface, ts Tailscale, fw Firewall, proxy Proxy, proxyURL, class, node string) *Controller {
	return &Controller{
		kube: kube, ts: ts, fw: fw, proxy: proxy, proxyURL: proxyURL, class: class, node: node,
		poll:    15 * time.Second,
		owned:   make(map[tailcfg.ServiceName]bool),
		waiting: make(map[tailcfg.ServiceName]bool),
	}
}

// Run watches Services and EndpointSlices and reconciles on change, and
// every poll interval to pick up VIPs once control approves this node as a
// host. It blocks until ctx is done.
func (c *Controller) Run(ctx context.Context, resync time.Duration) {
	factory := informers.NewSharedInformerFactory(c.kube, resync)
	svcInf := factory.Core().V1().Services()
	epsInf := factory.Discovery().V1().EndpointSlices()

	kick := make(chan struct{}, 1)
	h := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { trigger(kick) },
		UpdateFunc: func(any, any) { trigger(kick) },
		DeleteFunc: func(any) { trigger(kick) },
	}
	if _, err := svcInf.Informer().AddEventHandler(h); err != nil {
		log.Printf("services: add handler: %v", err)
		return
	}
	if _, err := epsInf.Informer().AddEventHandler(h); err != nil {
		log.Printf("services: add handler: %v", err)
		return
	}
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), svcInf.Informer().HasSynced, epsInf.Informer().HasSynced) {
		log.Print("services: cache sync failed")
		return
	}
	log.Printf("services: hosting Services with loadBalancerClass %q", c.class)

	t := time.NewTicker(c.poll)
	defer t.Stop()
	for {
		svcs, _ := svcInf.Lister().List(labels.Everything())
		eps, _ := epsInf.Lister().List(labels.Everything())
		if err := c.Reconcile(ctx, svcs, eps); err != nil {
			log.Printf("services: reconcile: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-t.C:
		}
	}
}

func trigger(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Reconcile advertises the Services this node should host, withdraws the
// rest, points their VIPs at local pods, locks their pod ports to tailnet
// traffic, and publishes their hostname in the Kubernetes Service's status.
func (c *Controller) Reconcile(ctx context.Context, svcs []*corev1.Service, eps []*discoveryv1.EndpointSlice) error {
	plan := Desired(svcs, eps, c.class, c.node)
	local := plan.Local
	for _, n := range plan.Managed {
		c.owned[n] = true
	}
	want := make([]tailscale.ServiceSpec, 0, len(local))
	for _, h := range local {
		want = append(want, tailscale.ServiceSpec{Name: h.Name, HTTPS: h.HTTPS, Paths: h.Paths})
	}
	if err := c.ts.SyncServices(ctx, want, c.owned, c.proxyURL); err != nil {
		return err
	}

	st, err := c.ts.Status(ctx)
	if err != nil {
		return err
	}
	vips := tailscale.ServiceHostIPs(st)
	suffix := tailscale.MagicDNSSuffix(st)

	var dnat []firewall.ServiceDNAT
	var ready []Hosted
	routes := make(map[string]svcproxy.Route)
	for _, h := range local {
		if h.HTTPS && suffix != "" {
			routes[h.Name.WithoutPrefix()+"."+suffix] = svcproxy.Route{Backends: h.Ports[0].Backends, Allow: h.Allow, UserHeader: h.UserHeader}
		}
		var v4 []netip.Addr
		for _, ip := range vips[h.Name] {
			if ip.Is4() {
				v4 = append(v4, ip)
			}
		}
		if len(v4) == 0 {
			if !c.waiting[h.Name] {
				log.Printf("services: advertising %s; waiting for control to approve this node as a host", h.Name)
				c.waiting[h.Name] = true
			}
			continue
		}
		if c.waiting[h.Name] {
			log.Printf("services: %s approved, VIPs %v", h.Name, v4)
			delete(c.waiting, h.Name)
		}
		ready = append(ready, h)
		if h.HTTPS {
			continue // tailscaled terminates on the VIP and proxies to us
		}
		for _, vip := range v4 {
			for _, p := range h.Ports {
				dnat = append(dnat, firewall.ServiceDNAT{VIP: vip, Proto: p.Proto, Port: p.Port, Backends: p.Backends})
			}
		}
	}
	c.proxy.SetRoutes(routes)
	if err := c.fw.SetServices(dnat, plan.TailnetOnly); err != nil {
		return err
	}

	if suffix == "" {
		return nil
	}
	for _, h := range ready {
		if err := c.publishHostname(ctx, h.Service, h.Name.WithoutPrefix()+"."+suffix); err != nil {
			log.Printf("services: %s/%s: update status: %v", h.Service.Namespace, h.Service.Name, err)
		}
	}
	return nil
}

// publishHostname sets the Service's load balancer ingress to the Tailscale
// Service's MagicDNS name. Only the hostname is set: an ingress IP would make
// kube-proxy capture VIP traffic on every node. Every hosting node writes the
// same value, so a conflict just means another node got there first.
func (c *Controller) publishHostname(ctx context.Context, svc *corev1.Service, hostname string) error {
	ing := svc.Status.LoadBalancer.Ingress
	if len(ing) == 1 && ing[0].Hostname == hostname && ing[0].IP == "" {
		return nil
	}
	upd := svc.DeepCopy()
	upd.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: hostname}}
	_, err := c.kube.CoreV1().Services(svc.Namespace).UpdateStatus(ctx, upd, metav1.UpdateOptions{})
	if errors.IsConflict(err) {
		return nil
	}
	return err
}
