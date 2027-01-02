---
title: Kubernetes clusters
description: Check a running Kubernetes cluster through its API, read-only - workloads, RBAC, namespaces, network policies, the version and its CVEs, the API server's settings and running images.
---

import ThemedImage from '@theme/ThemedImage';

`deaconguard kube scan` checks a running cluster through the Kubernetes API, read-only: it lists objects and changes nothing. It needs DeaconGuard 1.5.0 or later.

```bash
deaconguard kube scan                          # the kubeconfig's current context
deaconguard kube scan --context prod --images --fail-on high
deaconguard kube scan --format sarif --output cluster.sarif
```

It checks:

- **Workloads**: Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, and pods and ReplicaSets that no controller owns, with the same rules as [manifests](./config-checks.md#kubernetes): privileged containers, host namespaces and folders, capabilities, running as root, secrets in environment variables, and the rest. A Deployment's pods are checked once, through it.
- **RBAC**: cluster-admin bindings, wildcard roles, roles that read secrets or escalate.
- **Namespaces**: with pods but no NetworkPolicy, or no enforced Pod Security Standard.
- **The Kubernetes version**: past its end of life, behind its latest patch, and Kubernetes' own vulnerabilities from OSV (only the version is sent). The release dates come from endoflife.date.
- **The API server's settings**, where it runs as a pod, as kubeadm sets it up: authorization, anonymous requests, audit logging, encryption of secrets, profiling. Managed and embedded control planes (EKS, GKE, AKS, k3s) don't show them, and the scan says so.
- **Running images**, with `--images`: each image pods use is read from its registry, as [image scans](./images.md) do, and reported when a newer build fixes vulnerabilities. At most 100 images; registry logins come from `DEACONGUARD_REGISTRY_USERNAME` and `_PASSWORD`.

Kubernetes' own objects (`kube-system`, `kube-public`, `kube-node-lease`, and the built-in and kubeadm roles) need privileges by design and are left out; `--include-system` checks them too. Findings are accepted, as for manifests, with the `deaconguard.io/ignore` annotation on the object, or `--skip`. `--fail-on`, `--format` and `--output` work as for [pipelines](./ci-cd.md).

## In the dashboard

To check a cluster from the server, on a schedule and with notifications, install the **cluster agent** in it: `cluster.enabled=true` in the [Helm chart](../installation/kubernetes.md#4-the-cluster-itself). It enrolls with the same token as the chart's node agents, `enrollment.existingSecret` (create it with **Enroll a machine** > **Kubernetes**), and appears on **Hosts** as a Kubernetes cluster, with its own page. From 1.39.0, once the nodes have run the [Quantum readiness](./quantum.md#the-readiness-score) check, the page has a **Quantum readiness** line that adds up the nodes, and each node in the **Nodes** tab has its own badge.

<div className="screenshot">
  <ThemedImage
    alt="A cluster's page: live detection, scanning on change and the schedule for the whole cluster, counts of nodes, namespaces, vulnerabilities and misconfigurations, and the Workloads tab."
    sources={{ light: '/img/screens/kubernetes-cluster-light.png', dark: '/img/screens/kubernetes-cluster-dark.png' }}
  />
</div>

<div className="screenshot">
  <ThemedImage
    alt="The Workloads tab: namespaces with their deployments and pods, and each one's vulnerabilities and risky settings, such as a namespace without a NetworkPolicy."
    sources={{ light: '/img/screens/kubernetes-workloads-light.png', dark: '/img/screens/kubernetes-workloads-dark.png' }}
  />
</div>

### The cluster is what you manage

From 1.28.0, you manage a cluster as one, not node by node. Its settings are set on the cluster's page, and every node with a [node agent](../installation/kubernetes.md#3-the-agents) follows them, nodes that join later included:

- **Live detection:** one switch for the whole cluster. See [Live detection](./live-detection.md#kubernetes).
- **Scan when the cluster changes:** checks the cluster within a minute of a change, and the nodes' new containers as they start.
- **Schedules:** a schedule that scans the cluster scans its nodes too, with the checks that apply to each: the Kubernetes check on the cluster, the others on the nodes.
- **Tags:** the cluster's tags are its nodes' tags, for [notifications](./notifications.md) and maintenance windows.
- **Scan cluster and nodes:** the cluster's scan runs the Kubernetes check on the cluster, and the checks you tick on each node.

A node's page says **Follows CLUSTER's settings**, and a node's own switches, tags and live detection can't be changed: the API answers `409` and names the cluster. The one thing set on a node is **Exclude this node** (admins): an excluded node is left out of the cluster's scans and schedules, and live detection is off on it; it keeps the cluster's tags, and you can still scan it with **Scan this node**.

A cluster is one entry on **Hosts**, **Agents** and the dashboard, marked **Kubernetes**, with its nodes summed in it: how many, whether they're online, whether any runs an older agent, live detection on how many, and its nodes' vulnerabilities, each counted once (**Nodes**, linking to them). Its nodes are listed on its page, not as hosts of their own. The server ties a node agent's host to its cluster by the node's name, from the cluster agent's scan; when two machines have the same name, the one enrolled with the cluster's token wins.

A node that leaves the cluster, as when a node pool scales down, stays on the cluster's page, marked as gone, and is removed 3 days later once its agent has been silent since; the audit log says so. A node the cluster no longer lists whose agent still checks in, such as a renamed machine, becomes a host of its own.

### The cluster's page

The cluster's page shows its settings, then what it runs, from its latest scan:

- **Summary:** its nodes (Ready, and with a node agent), namespaces, pods and containers, and the critical and high vulnerabilities, misconfigurations and malware found in them.
- **Workloads:** a tree of **Namespace** > workload (**Deployment**, **StatefulSet**, **DaemonSet**, **CronJob**, …) > **Pod** > **Container**. Each level adds up the problems of those under it: a container's vulnerabilities and malware, a workload's [findings about its settings](#rules-for-clusters), a namespace's own (no NetworkPolicy, no Pod Security Standard). Each pod links to the node it runs on; each container shows its image, and whether its node agent checked that very container or the server checked its image. **Only with problems** is on at first, and Kubernetes' own namespaces are hidden until you show them; the filter finds a namespace, workload, pod, node or image by name.
- **Nodes:** each node's status, roles, address, OS, kernel and container runtime, its node agent and its version, its live detection, and its own vulnerabilities and malware. A node on an older agent than the others is marked, with how to upgrade. A node without a node agent says so: its packages aren't checked, and its containers only through their images. Each node opens its own page.
- **Runtime:** live detection on all the nodes: each node's state, events looked at and cost, and one stream of alerts from every node, each naming its node.
- **Vulnerabilities**, **Malware** and **File integrity:** the nodes' own findings from their latest scans, each once, with how many of the nodes it's on, such as **all 3 nodes** or **1 of 3 nodes**; open it for the nodes and, for a package, each node's version. Nodes made from one image mostly share their findings, so a vulnerable package on three nodes is one row, and one thing to fix. **Malware** has the malware and antivirus checks' findings. Each tab says on how many nodes the check has run. Containers' vulnerabilities stay on **Workloads** and **Images**.

From 1.29.0, the dashboard, its trends and fix deadlines count a cluster's nodes' vulnerabilities once too: the same package and vulnerability on several nodes is one finding of the cluster, and the cluster is one host. A node's own page and trend still show its own.
- **Images:** every image the pods run, with the namespaces and pods that run it and its vulnerabilities.
- **Cluster settings:** findings about the cluster as a whole, such as roles that give cluster-admin, the API server's settings, and the Kubernetes version.

A container's vulnerabilities come from its node agent's latest **Running containers** scan, matched by the container's ID, which Kubernetes and the node's runtime report alike; malware in the files a container wrote comes from the node agent's latest **Malware** or **Antivirus** scan the same way. A container its node agent hasn't checked shows its image's vulnerabilities, from [Running images](#running-images). Node agents before 1.21.0 name the container malware was found in but not its ID, so their findings are matched by name, when only one container on the node has it.

The cluster agent lists the cluster's nodes, namespaces and pods from 1.21.0: upgrade it to see the tree; until then the page shows the findings only. It lists up to 5000 pods, so a large cluster's scan stays small; the page says how many more there are.

The cluster agent checks what the API shows: the objects' settings, not what runs inside the containers. Vulnerable packages and libraries in your pods are found by the [node agent](../installation/kubernetes.md#3-the-agents)'s **Running containers** check, which reads each container's files on its node; see [Who checks what in your pods](../installation/kubernetes.md#who-checks-what-in-your-pods). The server also checks the images the pods run; see [Running images](#running-images).

A cluster runs one check, **Kubernetes**: **Scan cluster and nodes** runs it on the cluster and the checks you tick on its nodes, and a schedule with the Kubernetes check ticked runs it on every cluster it covers (and its other checks on machines). The cluster agent reads the cluster with the pod's read-only service account and sends what it found to the server, which adds the version's support and Kubernetes' own vulnerabilities, so the agent needs to reach only the API and the server. New critical and high findings, such as a privileged workload deployed since the last scan, are [notified](./notifications.md) as **New cluster findings**; a failed scan as for any host.

### Running images

From 1.20.0, each dashboard scan of a cluster also checks the images its pods run: their OS packages and libraries. From 1.20.1, it takes each build from where it is already known, and downloads only what isn't:

1. **From the node agents, without downloading anything.** A build a [node agent](../installation/kubernetes.md#3-the-agents)'s **Running containers** scan read from a running container in the last day is taken from that scan: the same build, matched by its digest, read from the node's own copy. With the node agent on every node and the Running containers check on a schedule, nothing is downloaded.
2. **From its registry**, for the others, as [image scans](./images.md) do: read as data, never pulled or run. This covers clusters without the node agent, such as EKS on Fargate or GKE Autopilot. To never read from registries, set `server.clusterImageRegistry: false` in the Helm chart (`DEACONGUARD_CLUSTER_IMAGE_REGISTRY=off` elsewhere); images no node agent read are then left unchecked, and the scan says how many.

The scan's notes say how many images came from each.

- **The build the pods run:** the cluster agent sends each pod's image with the digest its runtime reports, so the server checks that exact build, not whatever the tag points to now. Cluster agents before 1.20.0 send the tags only; the server checks each tag's current build, and the scan says so.
- **Findings:** each image with vulnerabilities to fix, or known to be exploited, is one finding: how many, the most urgent, and the namespaces and pods that run it. Critical and high ones are [notified](./notifications.md) as **New cluster findings**. The title stays the same while the counts change, so a rebuild with the same kind of problems isn't news; an image newly known to be exploited is. Add the image on the [Images](./images.md) page to see each vulnerability.
- **Private registries:** the server uses the registry logins saved on the Images page. An image it can't read is listed in the scan's notes.
- **Light:** each build is read once and its result kept for a day, so later scans, and **Scan when the cluster changes**, only read images they haven't seen; a scan of a cluster whose images are all known takes about a second. A scan reads at most 10 new images, one at a time, within 10 minutes, and at most 100 in all; the next scans read the rest. A failure is retried after an hour. The results are kept in the server's memory, so after a restart the images are read again once.
- The server reaches the registries itself, as for image scans: Docker Hub, GHCR, your private registries; only for builds no node agent read, and not at all with `server.clusterImageRegistry: false`.

### Scan when the cluster changes

On the cluster's page, **Scan when the cluster changes** has the cluster checked within about a minute of a change: the cluster agent watches workloads, roles, namespaces and network policies through the API (the `watch` permission, which the chart's role has), and counts only what a scan would see. A Deployment's rollout or a pod restarting isn't a change; a new spec, a new role binding or a pod no controller owns is. Changes within a minute of the last such scan wait for the next one, so a busy cluster is scanned at most once a minute.

### Check deploys as they happen

The cluster agent can also be the cluster's **admission webhook**: before Kubernetes saves a workload or role that someone creates or changes, it asks DeaconGuard, and DeaconGuard answers at once. `cluster.admission.mode` in the Helm chart chooses what the answer can be:

| Mode | What happens |
| --- | --- |
| `off` | The default. No webhook: Kubernetes never asks DeaconGuard. |
| `warn` | Every deploy goes through. The person or pipeline deploying sees DeaconGuard's warnings (1.5.0 and later; `cluster.admission.enabled=true` before 1.47.0). |
| `block` | A deploy with findings at `blockSeverity` or above (`critical` by default), or with an image that has vulnerabilities known to be exploited, is **refused**, with the reasons. Smaller findings only warn (1.47.0 and later). |

Block mode is the one part of DeaconGuard that can say no: it refuses new deploys your rules rule out. It never stops, changes or deletes what already runs, and the cluster agent keeps its read-only role; the API server acts on its answer.

#### How an answer is made

```text
kubectl, Helm, Argo CD, Flux, a CI job
        │  apply a Deployment
        ▼
Kubernetes API server ──HTTPS: "may this be saved?"──▶ DeaconGuard cluster agent
        ▲                                                │ the manifest rules, and the images it knows
        └───── allowed, or refused with the reasons ◀────┘
                                                         │ every 30 seconds, as the agent always connects
                                                         ▼
                                           DeaconGuard server: keeps each decision, notifies,
                                           and sends back what it knows about the images
```

1. **Who asks:** the Kubernetes API server, for every create or change of a Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, Role, RoleBinding, ClusterRole or ClusterRoleBinding, outside the left-out namespaces. A controller's pods, ReplicaSets and Jobs were checked through the controller, so they are let through.
2. **Who answers:** the cluster agent, from what it already holds, in milliseconds. It checks the object with the same rules as [manifest scans](./config-checks.md), and each image it runs against what the server has checked. It reads no image and asks the server nothing while Kubernetes waits, so deploys aren't slowed down and are still checked if the server is briefly down.
3. **The answer:** allowed with warnings, or refused with a message that says what was wrong, how to fix it, that the cluster's admins chose to block it, and a link to the cluster's Admission tab, once the dashboard's address is set under **Notifications**.

#### What's checked

- **The workload itself**, on every request: privileged containers, host namespaces and paths, running as root, missing limits, risky roles, and the other manifest rules. `severity` (`medium` by default) is the least that warns.
- **Its images**, from what DeaconGuard has already checked: [image scans](./images.md), including the new pushes of [watched repositories](./images.md#watch-a-repository), and the images the cluster runs, checked by cluster scans. An image with vulnerabilities known to be exploited is refused in block mode, or only warned about with `blockExploitedImages: false`.
- **A new image DeaconGuard hasn't seen** can't be judged while Kubernetes waits: reading it takes longer than Kubernetes allows. It is let through on the workload rules, and the server checks it in the background, so the next deploy of it gets the full answer. To judge images before their first deploy, scan them in CI with the [GitHub Action or GitLab template](./ci-cd.md), or watch their repository: a watched repository's new pushes are scanned within a minute or two, usually before Flux or Argo CD Image Updater deploys them.

#### What the person deploying sees

They see DeaconGuard's answer where they deploy, whatever they know of its settings. Say someone applies a privileged nginx whose image has exploited vulnerabilities:

```text
$ kubectl apply -f nginx.yaml            # warn mode
Warning: DeaconGuard DG-K8S-001 critical: Deployment web/nginx: container nginx is privileged
Warning: DeaconGuard image nginx:1.25 has 2 vulnerabilities known to be exploited; most urgent to fix: CVE-…, CVE-…
deployment.apps/nginx created

$ kubectl apply -f nginx.yaml            # block mode
Error from server (Forbidden): error when creating "nginx.yaml": admission webhook "block.deaconguard.io" denied the request: DeaconGuard blocked Deployment web/nginx:
- DG-K8S-001 critical: Deployment web/nginx: container nginx is privileged. A privileged container has every capability and the node's devices: it is root on the node. Remove privileged and add only the capabilities it needs
- image nginx:1.25 has 2 vulnerabilities known to be exploited; most urgent to fix: CVE-…, CVE-…. Use a newer build of the image
Your cluster's admins set DeaconGuard to block these; ask them if you need an exception. Details: https://dashboard.example.com/hosts/…?view=admission
```

| Where they deploy from | A refusal | A warning |
| --- | --- | --- |
| `kubectl` | The command fails (exit status 1) with the message above | Printed as `Warning:` lines; the deploy succeeds |
| Helm | `Error: UPGRADE FAILED: … denied the request: DeaconGuard blocked …` | Printed as warnings |
| A CI job running either | The step fails and its log holds the message | In the job's log |
| Argo CD | The application's sync fails, with the message | Not shown; see the Admission tab |
| Flux | The Kustomization or HelmRelease is not ready, with the message (`flux get kustomizations`, its events, and Flux's own alerts) | Not shown; see the Admission tab |

A refused object isn't saved, so there is no pod, pod log or event for it. A refused change to a workload that already runs leaves the running version in place: with GitOps, the cluster keeps the last good version while Git has the refused one, and the tool retries until Git changes. When a running Deployment's new pods are refused, such as after a scale-up, `kubectl describe deployment` and `kubectl get events` show `FailedCreate … DeaconGuard blocked …`.

#### What the admins see

<div className="screenshot">
  <ThemedImage
    alt="A cluster's Admission tab in block mode: counts of deploys blocked and warned about in the last day and week, and a list of refused deploys of nginx with when, who, the image, and why: a privileged container, and an image with vulnerabilities known to be exploited."
    sources={{ light: '/img/screens/admission-light.png', dark: '/img/screens/admission-dark.png' }}
  />
</div>

- **The cluster's Admission tab** in the dashboard: the mode, how many deploys were blocked and warned about in the last day and week, and each one: when, what, the images, who (the account Kubernetes names, such as `alex@example.com` or `system:serviceaccount:flux-system:kustomize-controller`) and why. Server-side test runs (`--dry-run=server`, and the first step of each Flux apply) are marked; the same decision again within an hour is counted on one line, so a GitOps tool retrying doesn't flood it. 5,000 decisions a cluster are kept, for 90 days.
- **Notifications:** **Blocked deploys** sends each refusal to the channels that choose it; warnings aren't sent.
- **The server's log**, a line for each refusal.
- The API server's own audit log, if the cluster has one turned on, records the webhook's answer too.

#### Settings

| Value | Default | What it does |
| --- | --- | --- |
| `cluster.admission.mode` | `off` | `off`, `warn` or `block` |
| `cluster.admission.severity` | `medium` | The least severity that warns: `critical`, `high`, `medium` or `low` |
| `cluster.admission.blockSeverity` | `critical` | In block mode, the least severity that refuses |
| `cluster.admission.blockExploitedImages` | `true` | In block mode, refuse images with vulnerabilities known to be exploited; `false` only warns |
| `cluster.admission.failClosed` | `false` | When the webhook can't answer, because the cluster agent's pod is down: `false` lets deploys through; `true` refuses every deploy it covers until it's back |
| `cluster.admission.excludeNamespaces` | `[]` | More namespaces to leave out, besides `kube-system`, `kube-public`, `kube-node-lease` and the release's own |

For example, block critical findings and exploited images, and warn about high ones:

```bash
helm upgrade deaconguard oci://ghcr.io/cloudopsshell/charts/deaconguard -n deaconguard --reset-then-reuse-values \
  --set cluster.admission.mode=block --set cluster.admission.severity=high
```

- **Exceptions:** the `deaconguard.io/ignore` annotation on an object accepts the rules it names, as in manifest scans, such as `deaconguard.io/ignore: DG-K8S-001`. Label a namespace `deaconguard.io/admission=off` to leave it out: `kubectl label namespace debug deaconguard.io/admission=off`. Either can be a way out in an emergency; so can `mode=warn`.
- **Try it first:** run `warn` for a while and read the Admission tab: what it lists is what `block` would refuse at the same severities, and `kubectl apply --dry-run=server` shows the answer without deploying.
- **Certificate and port:** the chart makes the webhook's certificate and keeps it across upgrades. The cluster agent's pod then listens on port 8443, for the API server only.
- **Light:** each answer is worked out in memory. The agent sends its decisions and questions every 30 seconds, and keeps at most 5,000 verdicts; the server checks new images one at a time, with the limits of cluster scans.
- **Kustomize:** the webhook is in the Helm chart only.

## Logging in

From your machine, `deaconguard kube scan` uses your kubeconfig (`KUBECONFIG`, or `~/.kube/config`), its current context or `--context`, with any of its logins: client certificates, tokens, or an exec plugin such as `aws eks get-token`, `gke-gcloud-auth-plugin` or `kubelogin`. Inside a cluster, without a kubeconfig, it uses the pod's service account.

It only needs to read. This ClusterRole is enough, and has no access to secrets:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: deaconguard-cluster-scan
rules:
  - apiGroups: [""]
    resources: [pods, namespaces, nodes]
    verbs: [get, list]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
    verbs: [get, list]
  - apiGroups: [batch]
    resources: [jobs, cronjobs]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies]
    verbs: [get, list]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [roles, rolebindings, clusterroles, clusterrolebindings]
    verbs: [get, list]
```

What the account may not list is left out, and the scan says so.

## In the cluster

To scan from inside the cluster, for example every night, bind the role above to a service account and run the DeaconGuard image as a CronJob:

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: deaconguard-cluster-scan
  namespace: deaconguard
spec:
  schedule: "0 3 * * *"
  jobTemplate:
    spec:
      backoffLimit: 0
      template:
        spec:
          serviceAccountName: deaconguard-cluster-scan
          restartPolicy: Never
          securityContext:
            runAsNonRoot: true
            seccompProfile: {type: RuntimeDefault}
          containers:
            - name: scan
              image: ghcr.io/cloudopsshell/deaconguard:1.5.0
              args: [kube, scan, --format, json]
              env:
                - {name: DEACONGUARD_HOME, value: /tmp/deaconguard}
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities: {drop: [ALL]}
              volumeMounts: [{name: tmp, mountPath: /tmp}]
          volumes: [{name: tmp, emptyDir: {}}]
```

## Rules for clusters

These rules need a live cluster; the [manifest rules](./config-checks.md#kubernetes) apply to its workloads and roles too.

**DISA Kubernetes STIG:** where a rule checks the same thing as a rule of the DISA Kubernetes STIG (V2R6, April 2026), its findings name the STIG rule, such as `DISA Kubernetes STIG: V-242390`, in their detail and in JSON and SARIF reports. Kubernetes' own vulnerabilities and an unsupported version map to V-242443. Many STIG rules check node files and flags DeaconGuard doesn't read through the API, so a clean scan is not a STIG assessment.

| Rule | Severity | Finding | Source | DISA STIG |
| --- | --- | --- | --- | --- |
| `DG-K8S-030` | Medium | A namespace has no NetworkPolicy: its pods accept traffic from anywhere | NSA/CISA Hardening Guide |  |
| `DG-K8S-031` | Low | A namespace doesn't enforce a Pod Security Standard | Pod Security Standards (baseline) | V-242437 |
| `DG-K8S-032` | High | The Kubernetes version gets no more security fixes | release support (kubernetes.io/releases) | V-242443 |
| `DG-K8S-033` | Low | The Kubernetes version is behind its latest patch release | release support (kubernetes.io/releases) | V-242443 |
| `DG-K8S-034` | Medium | Workloads run in the default namespace | DISA STIG | V-242383 |
| `DG-K8S-040` | Critical | The API server allows every request (AlwaysAllow) | NSA/CISA Hardening Guide | V-242382 |
| `DG-K8S-041` | Medium | The API server accepts anonymous requests | NSA/CISA Hardening Guide | V-242390 |
| `DG-K8S-042` | Medium | The API server keeps no audit log | NSA/CISA Hardening Guide | V-242402, V-242461 |
| `DG-K8S-043` | Medium | Secrets aren't encrypted at rest | NSA/CISA Hardening Guide | V-274882 |
| `DG-K8S-044` | Low | The API server's profiling endpoint is on | NSA/CISA Hardening Guide |  |
| `DG-K8S-045` | Medium | The Kubernetes dashboard is installed | DISA STIG | V-242395 |
| `DG-K8S-050` | High | A running image has vulnerabilities a newer build fixes | NSA/CISA Hardening Guide |  |
