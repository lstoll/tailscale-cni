package services

import (
	"context"
	"log"
	"time"

	"github.com/lstoll/tailscale-cni/internal/svcproxy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// UsersKey is the ConfigMap key holding the users file.
const UsersKey = "users.yaml"

// WatchUsers keeps set up to date with the users file in ConfigMap
// namespace/name until ctx is done. A ConfigMap that's missing or deleted
// means no users, so group: and user: selectors for relayed devices stop
// matching. A file that doesn't parse is logged and the last good one kept.
func WatchUsers(ctx context.Context, kube kubernetes.Interface, namespace, name string, resync time.Duration, set func(*svcproxy.Users)) {
	factory := informers.NewSharedInformerFactoryWithOptions(kube, resync,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
		}))
	inf := factory.Core().V1().ConfigMaps().Informer()
	load := func(obj any) {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok {
			return
		}
		u, err := svcproxy.ParseUsers([]byte(cm.Data[UsersKey]))
		if err != nil {
			log.Printf("services: users %s/%s: %v; keeping the previous users", namespace, name, err)
			return
		}
		log.Printf("services: loaded users from %s/%s", namespace, name)
		set(u)
	}
	if _, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    load,
		UpdateFunc: func(_, obj any) { load(obj) },
		DeleteFunc: func(any) {
			log.Printf("services: users %s/%s deleted; no users", namespace, name)
			set(nil)
		},
	}); err != nil {
		log.Printf("services: users: add handler: %v", err)
		return
	}
	factory.Start(ctx.Done())
}
