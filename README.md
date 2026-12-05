# Tailscale CNI

CNI driver for Kubernetes that manages subnet routes for pod CIDR ranges.
Designed around managing a host tailscale daemon, that already exists.

## Tailscale ACLs

```json
// Allow the network traffic
{
   "acls": [
      { "action": "accept", "src": ["tag:tailscale-cni-dev"], "dst": ["10.99.0.0/16:*"] }
   ],
   "tagOwners": {
      "tag:tailscale-cni-dev": ["autogroup:admin"]
   }
},
// Auto approve the CNI adding subnet routes.
"autoApprovers": {
		"routes": {
			"10.99.0.0/16": ["tag:tailscale-cni-dev"],
		},
	},
```

Adjust `10.99.0.0/16` to your `CLUSTER_CIDR`.

## Pod network isolation

The pod network behaves like a private network behind each node:

- **Pod to pod** (any node) keeps the pod's IP, so NetworkPolicy can match on it.
- **Pod to anything else**, including tailnet devices outside the cluster, is
  masqueraded as the node. Write tailnet ACLs for those destinations with the
  node tag as the source, not the pod CIDR.
- **Into pods**, the driver's nftables table drops traffic from outside the
  node unless it's from another pod, another cluster node's Tailscale IP, a
  reply to a connection a pod started, or traffic DNAT'd by a Service/hostPort
  (NodePort and LoadBalancer keep working). A tailnet device that can route to
  the pod CIDR still can't reach pod IPs directly.

Cluster nodes are the tailnet peers currently routing a subnet inside
`CLUSTER_CIDR`. The list refreshes every 30s and on node changes.

Flags:

- `-pod-ingress-allow` / `POD_INGRESS_ALLOW`: comma-separated CIDRs that may
  reach pods directly anyway (e.g. `100.89.18.80` for an admin laptop).
- `-pod-ingress-isolation=false` / `POD_INGRESS_ISOLATION=false`: turn the
  ingress filter off.

Keep the tailnet policy tight as well: only the cluster's tag should be granted
the pod CIDR, and only the cluster's tag should be in `autoApprovers` for it.
Tailscale only accepts a packet from a pod-CIDR source if the sending peer is
approved to route that subnet, so `autoApprovers` decides who can claim to be a pod.

## Tailscale Services

A `LoadBalancer` Service with `loadBalancerClass: tailscale-cni/service` is
published as a [Tailscale Service](https://tailscale.com/docs/features/tailscale-services).
Each node advertises it while that node has a ready endpoint for it, so
Tailscale spreads clients across those nodes, and a node whose pods fail
readiness or are drained stops advertising. Traffic for the Service's VIP is
DNAT'd straight to the local pods, so pods see the tailnet client's real IP
(NetworkPolicy applies) and both TCP and UDP work. TLS is up to the pod.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: web                                # Tailscale Service svc:web
  annotations:
    tailscale-cni/service-name: svc:web    # optional, defaults to svc:<name>
spec:
  type: LoadBalancer
  loadBalancerClass: tailscale-cni/service
  allocateLoadBalancerNodePorts: false
  selector: { app: web }
  ports:
    - { name: http, port: 80, targetPort: 8080 }
```

Before the driver can host it:

- Define the Service (`svc:web`) in the admin console or API, with ports matching the Kubernetes Service's.
- Let the node tag host it without manual approval:
  ```json
  "autoApprovers": { "services": { "svc:web": ["tag:tailscale-cni-dev"] } }
  ```

Once a node is approved, `status.loadBalancer.ingress` gets the hostname
(`web.<tailnet>.ts.net`). No IP is published, because kube-proxy would then
capture VIP traffic on every node.

### HTTPS mode

Annotate the Service with `tailscale-cni/mode: https` to have tailscaled
terminate TLS on 443 with a Let's Encrypt certificate for
`<name>.<tailnet>.ts.net`, and proxy plain HTTP to the pods. The Service must
have exactly one TCP port, the pods' HTTP port; define the Tailscale Service
with `tcp:443` and `tcp:80`, and grant both. Port 80 redirects to https, so
typing the bare name in a browser works. Each hosting node fetches and renews its own certificate, so
keep the number of hosting nodes small (Let's Encrypt allows about five
duplicate certificates a week).

tailscaled proxies to the driver on the node (`-service-proxy-listen`, default
`127.0.0.1:9180`), which looks up the caller with WhoIs, resolves them to a
person, and forwards to a local pod.

#### Who's calling

A caller is one of:

- a device owned by a user: the person is their Tailscale login;
- a relayed device: a node tagged `tag:relay-device` that the network relay
  runs for one device, named `rd-<relay user ID>-<device ID>`. The person is
  whoever lists that relay user ID in the users file, if anyone;
- any other tagged node: no person.

The users file maps relay user IDs to people and gives them names and groups.
Point `-users-configmap` / `USERS_CONFIGMAP` at a ConfigMap (`namespace/name`)
with a `users.yaml` key; changes apply live:

```yaml
users:
  alice@example.com:                   # Tailscale login
    name: Alice
    relayUsers: ["01965028-e3d9-…"]    # relay user IDs that are Alice
    groups: [owner]
```

#### Who gets in

`tailscale-cni/allow` limits a Service to callers matching a comma-separated
list of selectors; everyone else gets a 403 from the proxy:

- `user:<login>`: that person, on a device they own or a relayed one
- `group:<name>`: anyone in that group in the users file
- `relay-user:<id>`: relayed devices with that relay user ID, listed or not
- `tag:<name>`: a tagged node with that tag

This is on top of the ACL grant, which decides who can connect at all. An app
with no login of its own can rely on it alone. If the users ConfigMap is
deleted, nobody resolves through it, so group selectors match no one.

`tailscale-cni/https-paths: /pub,/api` limits the Service to those path
prefixes (each also covers `/pub/...`). tailscaled answers anything else with
a 404 without reaching the pod.

#### What the pod sees

These headers are set on every request, replacing any the client sent:

| Header | |
|---|---|
| `X-Tailnet-User` | the person's login, if there is one |
| `X-Tailnet-Name`, `X-Tailnet-Groups` | their name and comma-separated groups |
| `Tailscale-User-Login`, `Tailscale-User-Name` | the same person, under Tailscale's names, so apps that understand those work for relayed devices too |
| `X-Tailnet-Kind` | `user`, `relayed` or `tagged` |
| `X-Tailnet-Node` | the caller's MagicDNS name |
| `X-Tailnet-Tags` | its tags, comma separated |
| `X-Tailnet-Relay-User`, `X-Tailnet-Relay-Device` | a relayed device's relay user ID and device ID |

`tailscale-cni/user-header: Remote-User` also puts the person's login in that
header, for apps that read the user from a header of their choosing.

tailscaled also sends `X-Forwarded-For` (the caller's tailnet IP) and
`X-Forwarded-Proto: https`. The pod sees the node as the client, and its port
is tailnet-only (below), so these headers can be trusted: only the node can
reach it.

### Tailnet-only ports

The pod ports behind a Tailscale Service only accept traffic that came through
the Service from the tailnet. When the node DNATs VIP traffic it sets a
conntrack mark (`0x01000000`), and anything else reaching those ports is
dropped: other pods (same node or not), the Service's own ClusterIP and
NodePort, other Services pointing at the same port, and tailnet devices
hitting the pod IP directly (even ones in `POD_INGRESS_ALLOW`). So a pod can
treat "arrived on this port" as "came from a tailnet client the ACL let in",
with the client's real tailnet IP as the source. In HTTPS mode the traffic
comes from the node instead, which is allowed (see below).

This covers every local pod backing the Service, ready or not, so a pod is
locked down while it's starting. There's still a brief window after a new pod
is created, before its EndpointSlice reaches the driver. Traffic from the
node itself (kubelet probes, hostNetwork pods) isn't filtered.

Give the pod a separate port for tailnet traffic when it also serves the
cluster. If it can't, annotate the Service with `tailscale-cni/tailnet-only:
"false"`: its ports then follow the normal rules, and the pod must not trust
the source IP.

Separately, every node drops traffic from pods whose source isn't in that
node's pod CIDR, so a pod can't pretend to be a tailnet client.

Notes:

- Only tailnet traffic arriving on `tailscale0` is DNAT'd. A pod in the cluster
  reaches the Service over the tailnet like any other client.
- IPv4 only. Pods are IPv4, and nftables can't NAT between families, so the
  Service's IPv6 VIP isn't DNAT'd and connections to it are refused right away.
  MagicDNS still returns the AAAA record. Clients that try every address (curl,
  Go's `net.Dial`, Happy Eyeballs) fall back to IPv4 within milliseconds, but a
  client that dials only one address must use IPv4 (e.g. Go's `tcp4`).
- The driver only touches serve config entries it wrote (Tun mode, or HTTPS
  proxying to its own listener) for Services it manages, and leaves your own `tailscale serve` config alone. If a Service is
  deleted while the driver isn't running, it stays advertised on that node;
  remove it with `tailscale serve clear svc:<name>`.
- `-service-lb-class` / `SERVICE_LB_CLASS` changes the class; `-service-lb-class=` turns this off.

## Tailscale prefs this driver changes

These are saved in tailscaled's own state, so they stay set after the DaemonSet is removed.

- **Advertise routes**: adds this node's pod CIDR.
- **Advertise services** and **serve config**: adds or removes Tailscale Services as above.
- **Accept routes** (`RouteAll`): on, so the node learns other nodes' pod CIDRs.
- **Subnet SNAT** (`NoSNAT`): disabled, so pods see the real source IP of
  traffic from other nodes and tailnet clients. NetworkPolicy relies on this.
- **Netfilter mode**: unchanged unless `-tailscale-netfilter-mode` /
  `TAILSCALE_NETFILTER_MODE` is set. `nodivert` stops tailscaled from hooking its
  chains into `FORWARD`/`INPUT`/`POSTROUTING`. Otherwise its `ts-forward` chain
  ACCEPTs everything from `tailscale0`, and if it lands ahead of the policy
  engine's chain, network policy is skipped for that traffic.
