# DeaconGuard

DeaconGuard finds what's vulnerable, misconfigured or compromised across Linux servers, Kubernetes clusters and container images, and shows it in one dashboard. It is free and open source (MIT).

![The DeaconGuard dashboard](https://docs.deaconguard.io/img/screens/dashboard-light.png)

**What it checks:**
- **Vulnerabilities:** OS packages, application libraries, and the images your pods run.
- **Misconfiguration:** risky host settings, plus Kubernetes workloads, RBAC and namespaces.
- **Signs of compromise:** malware scans, and live detection with eBPF on each node.

This chart runs three parts. Turn on the ones you need:

| Part | Value | What it does |
|---|---|---|
| Server | `server.enabled` (on by default) | The dashboard and the API. It stores its data on a small volume. |
| Node agent | `agent.enabled` | A DaemonSet that checks each node. |
| Cluster agent | `cluster.enabled` | Checks the cluster itself: workloads, RBAC, namespaces and images. |

The chart and the image are signed with Sigstore (keyless). See [Verify a release](https://docs.deaconguard.io/security/verify-a-release).

## Install the server

```bash
kubectl create namespace deaconguard
kubectl label namespace deaconguard pod-security.kubernetes.io/enforce=restricted
kubectl -n deaconguard create secret generic deaconguard-admin \
  --from-literal=password="$(openssl rand -base64 18)"
helm install deaconguard oci://ghcr.io/cloudopsshell/charts/deaconguard \
  -n deaconguard --set server.admin.existingSecret=deaconguard-admin
```

1. Open the dashboard with `kubectl -n deaconguard port-forward svc/deaconguard 8443:8443`, then go to `https://127.0.0.1:8443`. The certificate is self-signed until you give it one.
2. Sign in as `admin`. The password is in the `deaconguard-admin` secret.

## Add the agents

1. In the dashboard, go to **Agents**, then **Enroll a machine**, then **Kubernetes**. Copy the token it makes.
2. Put the token in a secret and install the agents in their own namespace. Replace `deaconguard1.…` with your token:

```bash
kubectl create namespace deaconguard-agent
kubectl label namespace deaconguard-agent pod-security.kubernetes.io/enforce=privileged
kubectl -n deaconguard-agent create secret generic deaconguard-enrollment \
  --from-literal=token='deaconguard1.…'
helm install deaconguard-agent oci://ghcr.io/cloudopsshell/charts/deaconguard \
  -n deaconguard-agent --set server.enabled=false \
  --set enrollment.existingSecret=deaconguard-enrollment \
  --set agent.enabled=true --set cluster.enabled=true --set cluster.name=production
```

Each node, and the cluster as `production`, appear in the dashboard within a minute.

**Nodes with Linux 4.18 to 5.7** (such as RHEL 8 or Ubuntu 20.04) also need `--set agent.olderKernels=true` for live detection.

## More

- [Kubernetes guide](https://docs.deaconguard.io/installation/kubernetes): every value; Flux and Argo CD; ingress and certificates; agents outside the cluster.
- [Upgrade notes](https://docs.deaconguard.io/upgrade-notes): what each release changes.
- [Source and issues](https://github.com/Cloudopsshell/deaconguard)
