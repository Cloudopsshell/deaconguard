# Changelog

All notable changes to DeaconGuard are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and DeaconGuard uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Breaking changes
only come in a new major version; they are listed under **Changed** with
upgrade notes.

## [Unreleased]

## [1.47.0] - 2027-01-02

### Added

- **Block mode for admission.** `cluster.admission.mode` in the Helm chart chooses whether Kubernetes asks the cluster agent about each deploy: `off` (the default), `warn`, which lets everything through with DeaconGuard's warnings, as `cluster.admission.enabled=true` did, or `block`, new, which refuses a workload with findings at `cluster.admission.blockSeverity` or above (`critical` by default), or whose image has vulnerabilities known to be exploited (`blockExploitedImages`, on by default), and warns about the rest. The refusal says what was wrong, how to fix it, and that the cluster's admins chose to block it, and kubectl, Helm, CI jobs, Argo CD and Flux show it. Nothing that already runs is stopped or changed.
- **Images are judged at deploy time** in both modes, from what DeaconGuard has already checked: image scans, including watched repositories' new pushes, and the images clusters run. An image it hasn't seen is let through on the workload's rules and checked in the background, so its next deploy is judged.
- **The cluster's Admission tab** lists each deploy warned about or refused: when, what, its images, the account that made it, and why, with counts for the last day and week. Server-side test runs are marked; the same decision again within an hour is counted on one line. Kept for 90 days, 5,000 a cluster. New in the API: `GET /api/hosts/{id}/admission`.
- **Blocked deploys** notifications: each refusal, with what, who and why. Existing channels don't receive them until it's ticked.
- The AI assistant tool `get_cluster` includes the cluster's admission decisions.
- `cluster.admission.failClosed` refuses deploys while the webhook can't answer, for clusters that would rather wait than let anything through unchecked; off by default. `cluster.admission.excludeNamespaces` leaves more namespaces out, and a namespace labelled `deaconguard.io/admission=off` is left out too.

### Changed

- The webhook is named after its mode, `warn.deaconguard.io` or `block.deaconguard.io`, which kubectl prints with a refusal.
- Database schema 39: the admission decisions and each cluster's mode.

## [1.46.0] - 2026-12-17

### Added

- **Use with AI assistants.** `deaconguard mcp` lets AI assistants that support the Model Context Protocol (MCP), such as Claude Desktop, Claude Code, VS Code and Cursor, read a DeaconGuard server: the summary, hosts, a scan's findings (by check, severity or text), vulnerabilities, live detection alerts and the steps to take about them, Kubernetes clusters and registry images. It runs on the person's own computer, started by their assistant, and reads the server's API with an API token, best one with the Viewer role; nothing changes on the server. It changes nothing, and tells the assistant to treat what it reads as data, not instructions. `--allow-scans` adds a tool to start scans, which needs an Operator token and is in the audit log. It checks the address, certificate (`--ca-file` for the server's own) and token when it starts. DeaconGuard contains no AI and sends nothing to one. See [Use with AI assistants](https://docs.deaconguard.io/usage/ai-assistants).
- The documentation has an `llms.txt`: every page with its description, for AI tools that read documentation.

## [1.45.0] - 2026-12-13

### Added

- **Settings of running containers.** The Docker host check also looks at each running container started with `docker run` or Compose: whether it is privileged, shares the machine's network, processes or shared memory, adds capabilities that reach the machine, turns off seccomp, AppArmor or SELinux, mounts the machine's own folders or disks, or gets passwords, tokens or keys in environment variables (only the variables' names are reported, never their values). It also names the containers that run as root without user namespaces, have a writable root file system, keep Docker's default capabilities, or have no memory limit. Each finding says what to change, in Compose or for `docker run`, as the container was started. The **Docker host** tab has a table of the running containers and their settings. Containers that Kubernetes started are left to the Kubernetes check, and DeaconGuard's own agent is left out. It only reads. Agents 1.45.0 and later.

## [1.44.0] - 2026-12-12

### Added

- **Docker host check.** A new check, `docker`, looks at how Docker itself is set up on a machine: whether its API is open to the network or to every local account without a client certificate; who can control it, which is as good as root (the docker group, a socket with loosened permissions, and containers given the socket); settings files and keys others can change or read; and the settings in force: user namespaces, `no-new-privileges`, the system call filter (seccomp), AppArmor or SELinux, cgroups version, log limits, live restore and registries without encryption. With the ufw firewall on, it names the container ports that are open past it. Each finding says what to change, and what that affects. It knows rootless Docker, and a stopped engine is never started. The host's **Docker host** tab lists who can control Docker and its settings. It only reads. Agents 1.44.0 and later.
- **New configuration findings** notifications include new medium or worse findings of the Docker host check.

### Fixed

- A scan's page opened while the scan runs says so, and shows the report once it's done. It said the scan had produced no report, until reloaded.
- The documentation said a server audit runs every check; it runs six of them, and says which.

## [1.43.0] - 2026-12-12

### Added

- **Who signed an image.** Each check of an image in a registry, on the Images page and with `image scan`, reads the image's signatures and checks them: that the signature is of this image, that its certificate came from the public Sigstore service and was valid and logged, and that the public log has it. The dashboard shows whether each image is signed, and an image's page who signed it and when. Reads `cosign` signatures beside an image or attached to it, and signed build provenance; Notation signatures show as signed, not verified. Nothing is sent to Sigstore: only the registry is asked, for a few small files.
- `image scan --signed-by PATTERN` exits with status 4 unless that signer signed the image, such as `'https://github.com/acme/shop/*'`; `--fail-on-unsigned` does without a verified signature by anyone; `--signature-key FILE` gives the public key of an image signed with one. The GitHub Action has `signed-by`, `fail-on-unsigned` and `signature-key`.
- API: image scans have `signature`, and their result `signature` with the signers. Database schema 38.

## [1.42.0] - 2026-12-12

### Added

- **What to do about a live detection alert.** Each alert on the Runtime tab has **What to do**: numbered steps with commands to copy, worked out for that alert: check that the process is still the same one, stop it, look at its file and move it away as evidence, block the address it talks to, pause its container, or cut its pod's network while it keeps running. For a changed file, they show the file, what it now allows and who was logged in. DeaconGuard never runs them: the agent still only reads, and nothing in the dashboard can stop a program. Attackers choose file names, so names are quoted, and one that could mislead gets no command. Works for alerts from older agents and those already stored. API: `GET /api/live/alerts/{id}/steps`.

### Security

- Updated libraries: `golang.org/x/net` 0.64.0, `golang.org/x/sys` 0.51.0 and `golang.org/x/crypto` 0.60.0.

## [1.41.0] - 2026-12-11

### Added

- **Watched files: choose what live detection watches.** Beyond accounts, sudo rules, SSH keys, scheduled jobs and startup files, admins can now watch their own files and folders (file integrity monitoring), such as a web root, an app's settings, certificates or `/usr/local/bin`: **Settings → Watched files**, for a host, a cluster or all hosts, with a severity for each, up to 32 a machine. A change is alert `DG-RT-014`, as it happens, with the program, account and container that made it; and a check every 10 minutes, which reads only file details, never contents, catches what the kernel can't see: files deleted, permissions or owners changed, and files written by a relative path. Package updates aren't alerted on. The kernel's filter takes 33 chosen paths on Linux 5.8 and later and 9 on older kernels; the periodic check covers the rest, and the host's Runtime tab says which. API: `GET`, `POST`, `PUT` and `DELETE /api/live/watched`. Agents 1.41.0 and later.

### Changed

- **Database schema 37:** a table for the watched paths, and two columns for what each machine watches.

## [1.40.0] - 2026-12-10

### Added

- **Terraform and CloudFormation in `config scan`.** Terraform folders (`.tf`, `.tf.json`, with variables' defaults, `terraform.tfvars`, `*.auto.tfvars` and `locals` filled in), saved plans from `terraform show -json`, and CloudFormation templates in YAML or JSON are checked for the mistakes that most often expose a cloud account: S3 and Cloud Storage buckets open to everyone, S3 public access blocks turned off, security groups, firewall rules and network security rules that open SSH, RDP, a database port or every port to the internet, unencrypted EBS, RDS, EFS and ElastiCache storage, IAM policies that allow every action, or all of a service's, on every resource, roles anyone can assume, public databases, IMDSv1, EKS APIs open to the internet, old TLS and plain HTTP on Azure storage, and passwords written in the template. 18 rules, `DG-AWS-*`, `DG-GCP-*`, `DG-AZ-*` and `DG-CLOUD-001`; a value only known when Terraform runs is never reported. The same output formats, `--fail-on`, `--skip`, and `# deaconguard:ignore` comments; the GitHub Action and the GitLab template check them with `scan: config`. Terraform is read by DeaconGuard's own reader; nothing is downloaded, run or sent to a cloud account.

## [1.39.0] - 2026-12-09

### Added

- **Quantum readiness score.** Each machine that runs the Quantum readiness check gets a score: how many of the key exchanges it offers, its SSH server and its OpenSSL, are post-quantum. It shows as **Quantum-ready**, **Partly quantum-ready** or **Not quantum-ready** on the host's tab, beside the operating system on the Hosts page when a machine isn't ready, and on a cluster's page, which adds up its nodes and gives each node in the Nodes tab its own badge.
- **Cryptography bill of materials (CBOM).** A scan with the Quantum readiness check downloads as CycloneDX 1.6 with its OpenSSL and OpenSSH, the SSH server's key exchange methods, its SSH host keys and certificates, and each algorithm's NIST post-quantum security level: **CBOM (CycloneDX)** on the check's tab, `deaconguard sbom SCAN_ID --format cbom`, or `GET /api/scans/{id}/cbom`.
- **`--fail-on-quantum`** exits with status 4 when something has no post-quantum key exchange, whatever `--fail-on` says: `image scan` (the image's OpenSSL or OpenSSH), `tls check` (`DG-TLS-012`) and `net scan --tls` (`DG-TLS-012`, `DG-SSH-001`). The run summary says why.
- **GitHub Action:** `fail-on-quantum` and `fail-on-license` inputs for image scans.

### Changed

- **Database schema 36:** each check result keeps its quantum readiness score, worked out once when the scan is saved.
- The message of exit status 4 now covers every fail option: "found what --fail-on, --fail-on-license or --fail-on-quantum asked to fail on".

## [1.38.0] - 2026-12-09

### Added

- **Quantum readiness.** Traffic recorded today could be decrypted once a large quantum computer exists; a hybrid post-quantum key exchange prevents that. DeaconGuard now checks for it:
  - **Servers:** the new **Quantum readiness** check (`quantum`, agent 1.38.0) reports an SSH server that offers no post-quantum key exchange (`mlkem768x25519-sha256` or `sntrup761x25519-sha512`), read with `sshd -T`, with the fix for its OpenSSH version, and OpenSSL before 3.5, which has no ML-KEM. It lists the SSH host keys and the certificates in the usual server folders with their key types, to replace once post-quantum certificates are issued; the host's tab shows them in a **Cryptography on this machine** table.
  - **Network:** `tls check` and `net scan --tls` say whether each TLS service accepts `X25519MLKEM768` (`DG-TLS-012`) and show the certificate's key; `net scan --tls` and the dashboard's Network page read each SSH server's key exchange methods, without logging in (`DG-SSH-001`).
  - **Images:** `image scan` has a **Post-quantum** line naming the image's OpenSSL and OpenSSH and whether they can do it, also in JSON (`post_quantum`) and the CI run summary.

## [1.37.0] - 2026-12-09

### Added

- **Secrets in files.** DeaconGuard looks for passwords, private keys and tokens left where they shouldn't be: AWS, Google Cloud, Azure, GitHub, GitLab, Slack, Stripe, npm, PyPI, Docker Hub, SendGrid, OpenAI, Anthropic, Hugging Face and DigitalOcean tokens, private keys, passwords in database URLs and in `.env` files (21 rules, `DG-SEC-001` to `DG-SEC-021`). Only the kind, the file and line, and a few characters are reported, never the secret. It looks in three places:
  - **Images:** every image scan reads the text files of every layer, so a secret is found even when a later layer deletes its file; the finding names the layer. `image scan` lists them and counts them for `--fail-on`; `--skip-secrets` leaves them out. The dashboard's image page has a **Secrets in the image's files** section.
  - **Servers:** the new **Secrets in files** check (`secrets`, agent 1.37.0) reads configuration, scripts, web sites and shell history in `/etc`, home folders, `/opt`, `/srv`, `/var/www`, `/usr/local` and `/app`, leaving places keys belong, such as `~/.ssh`, to the attack path check. New secrets send the **Attack paths and secrets** notification.
  - **Project folders:** `deaconguard secrets scan PATH...`, and `scan: secrets` in the GitHub action, with `--fail-on`, `--skip` and SARIF, JUnit and JSON reports. `deaconguard:ignore` on a line skips it.
- **Licences of libraries.** The library check reads the licence each npm, Python and PHP library declares, turns names into SPDX IDs, and sorts them from permissive to not open source. SBOMs carry them (CycloneDX and SPDX). `image scan` shows a **Library licences** line and the libraries under strong or network copyleft or a licence that isn't open source; `--fail-on-license strong-copyleft` (or `weak-copyleft`, `network-copyleft`, `not-open-source`) stops a build on them.
- **Packages bundled inside others.** The library check, running containers and image scans read npm's own dependencies (`lib/node_modules/npm/node_modules`) and the packages pip and setuptools carry (`pip/_vendor/vendor.txt`, `setuptools/_vendor`). On the official `python` and `node` images, that finds the vulnerable `urllib3`, `setuptools`, `msgpack`, `undici`, `glob`, `brace-expansion` and others that were missed before.

### Changed

- **The layer cache is read again once.** Layers cached by an earlier release don't hold secrets or bundled packages, so the first scan of each image after upgrading reads its layers again, as a first scan does.

## [1.36.2] - 2026-12-05

### Added

- **Artifact Hub:** the Helm chart is listed at [artifacthub.io](https://artifacthub.io/packages/helm/deaconguard/deaconguard) as a verified publisher. The chart now has a README, plus annotations for its category, licence, image and links.

### Changed

- **Contributor License Agreement check:** it works with GitHub's new default block on `pull_request_target`, and no longer uses an archived third-party action. Contributors sign the same way, by replying on their pull request.
- **Updated libraries:** the SQLite driver and the dashboard's libraries. Nothing behaves differently.


## [1.36.1] - 2026-12-03

### Fixed

- **Debian and Ubuntu severities:** Debian leaves most new CVEs unrated ("not yet assigned"), and those showed as unknown: on an nginx image, 356 of 470 vulnerabilities. They now take their CVSS v3 score from OSV, using Debian's or Ubuntu's own OSV record first and the plain CVE record after; only CVE IDs are sent, and records are kept for a day. The distribution's own rating is still used wherever it gave one. On the nginx image, unknown drops from 356 to 105; the rest have no published score yet.

### Changed

- **Updated libraries:** the SQLite driver, compression, the dashboard's libraries, and the release workflow's code scanning upload and SBOM tool. Nothing behaves differently.

## [1.36.0] - 2026-11-26

### Added

- **Live detection on Linux 4.18 to 5.7**, with agents 1.36.0 and later: RHEL, Rocky Linux and AlmaLinux 8, Ubuntu 20.04 and Debian 10, with every alert of newer kernels. The agent tries the kernel's ring buffer, new in 5.8, and without it runs a second build of the same watchers that reports through per-CPU perf buffers (256 KB in all), reads memory with the older helpers and has its loops written out, as kernels before 5.3 accept none. RHEL 8's kernel has the ring buffer and runs the usual watchers. On kernels before 5.11, the agent lifts its locked-memory limit, which those kernels count the watchers' maps against. Linux older than 4.18, such as RHEL 7, still shows **Not supported**.
- **`agent.olderKernels`** in the Helm chart gives the node agent `SYS_ADMIN` and `SYS_RESOURCE` for live detection on nodes with Linux 4.18 to 5.7, which predate the `BPF` and `PERFMON` capabilities. Off by default. With Kustomize or Docker Compose, add the two capabilities to the agent.

### Fixed

- **A clearer reason when the agent can't load the watchers** on a kernel before 5.8: it names `SYS_ADMIN` and `SYS_RESOURCE`, which those kernels need, instead of `BPF` and `PERFMON`.
- **The config check's Summary heading separates its paths**: "Dockerfiles and manifests in Dockerfile, deploy", not "in Dockerfile deploy".
- **The Summary page's note on a refused code scanning upload starts with a capital letter.**
- **The Jenkins example runs both checks** when the first finds something, with `catchError`; before, the image check's findings stopped the build before the Dockerfile and manifest check ran. The Warnings plugin tip adds `enabledForFailure: true`, without which the plugin skips a failed build. Both were tried on Jenkins 2.528 LTS.

### Changed

- Updated `golang.org/x/net` to 0.63.0, `actions/setup-go` to 7.1.0, and the dashboard's minor and patch dependencies.

## [1.35.0] - 2026-11-18

### Added

- **The GitHub action shows what it found on the run's Summary page**, in public and private repositories on every GitHub plan: whether each check passed, the counts by severity, and the 20 worst findings with what to do about each, the exploited ones first. It's on by default; `summary: "false"` turns it off, and the new `summary` output says whether it was written. `deaconguard image scan` and `deaconguard config scan` get `--summary FILE`, which adds the same Markdown summary to any file, for other pipelines.

### Changed

- **A refused upload to GitHub code scanning no longer fails the job.** With `upload-sarif: "true"` in a private repository without GitHub Code Security, or without the `actions: read` permission, GitHub refuses the report, and the action failed the job even when the image was clean. It's now a warning that says why, on the run and on its Summary page; whether the job passes depends only on what the check found.

### Fixed

- **The CI/CD examples work as written.** The GitHub Actions example no longer turns on the code scanning upload, which most private repositories can't use; the docs say who can, and which permissions it needs. The examples for GitHub Actions, GitLab CI, Jenkins, Bitbucket and Azure DevOps name the current release instead of 1.4.0.

## [1.34.0] - 2026-11-16

### Added

- **The dashboard says when a newer DeaconGuard is out.** Beside the version at the bottom of the sidebar, admins see the newest release, such as **1.34.0 available**, linked to its upgrade notes; **Settings → New versions** shows the same, when the server last checked, and links to how to upgrade. Once a day the server reads the newest release's number from `get.deaconguard.io/stable.txt`, the file the install script reads. The request says nothing about the server: no version, no identifier, no numbers. Nothing is installed by itself. It's on by default; turn it off under **Settings → New versions**, or for good with `DEACONGUARD_UPDATE_CHECK=off` in the server's environment. `DEACONGUARD_UPDATE_URL` names a mirror of that file for networks without internet access. A server that can't reach the address just shows nothing. New in the API: `GET /api/update` and `PUT /api/settings/updates`, for admins.

### Fixed

- **The install script works with `sudo` on Red Hat's family and Fedora.** On RHEL, AlmaLinux, Rocky Linux, Oracle Linux, Amazon Linux and Fedora, `sudo` leaves `/usr/local/bin` out of the `PATH`, so the script couldn't find the cosign it had just installed there and stopped with "the signature of checksums.txt is NOT valid", although the signature was never checked. It now runs cosign by its full path, and says so when cosign can't be run instead of calling the signature invalid. The fix has been in the script at get.deaconguard.io since 2026-11-16, for every release.

## [1.33.1] - 2026-11-15

### Changed

- **New contact addresses.** Security reports go to security@deaconguard.io, and the packages and Helm chart name hello@deaconguard.io as maintainer. The README has a Contact section.
- **Updated libraries:** the SQLite driver (1.62.0), compression and system libraries, and the dashboard's build tools. No change in behaviour.

## [1.33.0] - 2026-11-08

### Added

- **Live detection names the container**, with agents 1.33.0 and later: an alert from a process in a container has the container's name and image, and in Kubernetes its namespace and pod, shown on the Runtime tab, in notifications and in the API. The Runtime tab's **Show** menu filters alerts by container, or to the machine's own processes. The agent finds the container from the cgroup the kernel recorded with the event, so short-lived programs and agents in their own process namespace are covered, and asks Docker, Podman, containerd or CRI-O about each container once.
- **Live detection allowlist:** **Don't alert on this again** on an alert, or **Settings → Live detection allowlist**, adds a rule that skips expected alerts on a host, a cluster or all hosts, such as a backup tool loading its kernel module or build jobs running programs from `/tmp`. A rule names one alert rule and at least one program, file, image (every tag, or one), container or namespace. Skipped alerts are counted per rule and host, shown in Settings and on the Runtime tab; rules are audited. Agents 1.33.0 and later skip matches before the alert rate limit; the server skips them for older agents. Database schema 35.

### Fixed

- **A scheduled scan whose time is skipped when the clocks go forward runs an hour later**, as documented, in every time zone. In zones west of UTC, such as America/New_York, it ran an hour early instead.

## [1.32.0] - 2026-11-06

### Added

- **Live detection watches privilege, kernel modules and other processes**, with agents 1.32.0 and later: a process that isn't root becoming root without sudo or another setuid program, as an exploit does (`DG-RT-030`, high; critical from a temporary folder or memory); a kernel module loaded, or a load tried, other than the system's drivers by modprobe or udev from `/lib/modules` (`DG-RT-031`, high); a process taking control of another with `ptrace`, other than a debugger at a terminal, and always when the other is `sshd`, `sudo` or another process holding credentials (`DG-RT-032`, high); and a process writing into another's memory with `process_vm_writev` (`DG-RT-033`, high). Root inside a user namespace isn't root on the machine and isn't reported. Alerts name the module's file and parameters, or the process taken over, found by its container's own process number in a container. The watchers look only at these rare calls, so they cost nothing measurable. It's part of live detection, so it's off until live detection is turned on.

## [1.31.0] - 2026-11-05

### Added

- **The first scan runs on its own:** the server scans the first machine that enrolls, once, with the recommended checks. With the install script, that's the server's own machine, right after the install, so the dashboard shows results within a minute or two instead of staying empty until someone finds **Scan now**. While nothing has been scanned, the dashboard leads with **Scan this server now**, or shows the scan running.
- **Recommended checks:** the scan dialog ticks **Package vulnerabilities**, **Malware & compromise indicators**, **Security configuration**, **Host changes** and **Attack paths** at first, marked **recommended**, with **Use the recommended checks** to tick them again. They find what a person can act on and take seconds. `deaconguard scan` and the API without `checks` still run packages only.
- **README quick start:** install, open the dashboard, first results, right under the tagline.

### Changed

- The scan dialog says **better with sudo** only for a machine the server scans itself, not for agents, which run as root.
- The dashboard mentions Ubuntu Pro and old kernels, among what holds fixes back, only when there are Ubuntu hosts.
- **Install script:** with no terminal to ask for the first dashboard account (cloud-init, Ansible, `docker exec`), it stops before installing anything and shows how to pass the account through the pipe: `curl -fsSL https://get.deaconguard.io | sudo sh -s -- --admin-user NAME --admin-password-file FILE`. `deaconguard setup server` says the same. On a machine without systemd, such as Alpine, it shows how to run DeaconGuard with Docker Compose instead of only stopping.

## [1.30.0] - 2026-11-05

### Added

- **Live detection watches network connections**, with agents 1.30.0 and later: a reverse shell, a shell whose input and output are a network connection (`DG-RT-020`, critical); a program started from `/tmp`, `/var/tmp`, `/dev/shm` or memory, or a process it started, connecting out (`DG-RT-021`, high); and a connection to a port crypto-mining pools listen on, on the internet (`DG-RT-022`, medium). The kernel watchers drop every other connection, local sockets first, so the agent hears only these; a connection costs about 0.4 µs more. Alerts name the address and port, shown on the Runtime tab and in notifications (`remote` in the API). It's part of live detection, so it's off until live detection is turned on.

### Changed

- **Database schema 34:** live detection alerts keep the connection's address.

## [1.29.0] - 2026-11-02

### Added

- **A cluster's nodes' findings, combined:** the cluster's page has **Vulnerabilities**, **Malware** (with the antivirus check's findings) and **File integrity** tabs listing the nodes' findings from their latest scans, each once, with how many of the nodes it's on ("all 3 nodes", "1 of 3 nodes"); opening it names the nodes and, for a package, each node's version. `GET /api/hosts/{id}/cluster/findings?check=packages|malware|antivirus|integrity`.

### Changed

- **A cluster's vulnerabilities count once:** the same package and vulnerability on several of a cluster's nodes is one finding of the cluster on the dashboard (what to fix, known exploited, fix deadlines), its trends, the Vulnerabilities page's host counts, and the Hosts list's **Nodes** badge, which now opens the cluster's Vulnerabilities tab. Hosts have `nodes`, a cluster's combined counts. Trends count a cluster once from its first node scan after upgrading; before, its nodes counted one by one.
- **Live detection tries again every 5 minutes** on a machine that couldn't run it, instead of every hour, so mounting tracefs or granting the capabilities takes effect without restarting the agent.

## [1.28.0] - 2026-11-02

### Changed

- **A Kubernetes cluster is managed as one.** Its live detection, scanning when it changes, schedules and tags are set on the cluster's page, in a new settings card, and every node with a node agent follows them, nodes that join later included. A node's page says **Follows CLUSTER's settings**; its own switches and tags can no longer be changed (the API answers `409`, naming the cluster). The one setting left on a node is **Exclude this node** (admins), which leaves it out of the cluster's scans, schedules and live detection. On upgrade, whatever was turned on for any node is turned on for its cluster, node tags join the cluster's, and schedules that named a node name its cluster, so nothing that was on is turned off. A schedule that scans a cluster scans its nodes too.
- **One row per cluster on Hosts:** a cluster's nodes are no longer listed under it, but summed in its row: how many, whether online, any on an older agent, live detection on how many, and the most critical and high vulnerabilities on any one node. They're listed on the cluster's **Nodes** tab, which adds each node's live detection and marks a node on an older agent. The dashboard counts a cluster once, with its nodes ("1 server · 1 cluster (3 nodes)"), and so does its **Live detection** card. `deaconguard host list` lists nodes under their cluster.
- **Scan cluster and nodes:** a cluster's scan runs the Kubernetes check on the cluster and the checks you tick on each node not excluded. `POST /api/hosts/{id}/scans` on a cluster accepts the node checks and answers with `nodes_started` and `nodes_skipped`.
- **Settings → Live detection** turns it on for new servers; a cluster's nodes follow their cluster. **Turn on for all** covers servers and clusters, and the counts count a cluster once.

### Added

- **The cluster's Runtime tab:** each node's live detection state, events and cost, and one stream of alerts from every node, each naming its node; **Send a test alert** asks every node where it's active.
- **Nodes that leave are removed:** a node the cluster no longer lists stays on its page, marked as gone, and is removed 3 days later once its agent has been silent since, with an audit log entry. One whose agent still checks in, such as a renamed machine, becomes a host of its own.
- `PUT /api/hosts/{id}/excluded`; `excluded` and `left_cluster_at` on hosts; a cluster's `GET /api/hosts/{id}/live` has `nodes`, and its alerts name their node (`host`).

## [1.27.0] - 2026-11-01

### Added

- **Live detection.** Between scans, the agent now watches its machine, the machine's containers, and Kubernetes nodes with the node agent, as attacks happen. DeaconGuard's own small watchers, loaded into the Linux kernel by the agent's own loader, see every program that starts and every write to a few sensitive files, and the agent's rules raise an alert within seconds: a program started from `/tmp`, `/var/tmp`, `/dev/shm` or memory (`DG-RT-001`); a shell started under a web server, PHP-FPM or a database (`DG-RT-002`, critical); a crypto miner (`DG-RT-003`, critical); a downloaded script piped into a shell with no person at a terminal (`DG-RT-004`); and writes to the accounts, sudo rules, SSH keys and SSH server settings, scheduled jobs, services and `/etc/ld.so.preload` (`DG-RT-010` to `DG-RT-013`) that the package manager didn't make, medium when made with the usual admin tools. It's **off until turned on**: admins turn it on for a host on its new **Runtime** tab, or for all hosts, and for new ones as they enroll, under **Settings → Live detection**; scans, schedules and notifications work the same either way. It needs agents 1.27.0 and later on Linux 5.8 or later. The Runtime tab shows the state, the events looked at in the last hour, missed events, the agent's CPU and memory, the alerts, and **Send a test alert** (operators); the Hosts list has a **Live detection** column, the dashboard a **Live detection** card, and `deaconguard host list` the state. Only alerts leave the machine, with passwords and tokens in command lines masked; the same alert is sent once every 10 minutes, at most 30 a minute. At rest the agent used 20 ms of CPU a minute and 22 MB on a test machine. See [Live detection](https://docs.deaconguard.io/usage/live-detection).
- **Runtime alerts** and **Live detection stopped** notifications.
- The upgrade note for agents older than the server says when they can't run live detection yet.

### Changed

- The Helm chart's and the Kustomize base's node agent, and the Compose file's agent, get the `BPF` and `PERFMON` capabilities, to load live detection's watchers.
- Database schema 32: hosts keep whether live detection runs on them, and its status and alerts.

## [1.26.0] - 2026-11-01

### Added

- **Attack paths**, a new check (`paths`): it finds the ways an account on a Linux machine could become root, and the secrets other accounts can read. Ways to root: sudo rules that need no password for everything, or that run a program which opens a shell or writes any file, such as `vim`, `find` or `python3`; members of the `docker`, `lxd` and `disk` groups; container runtime sockets other accounts can use; files root runs (from its crontabs, `/etc/cron.d`, the `cron.daily` folders, services running as root, unit files and sudo rules) that another account, or the folder they're in, lets someone change; folders in root's PATH others can write to; setuid programs in system folders that open a shell; and file capabilities that give root (`DG-AP-001` to `DG-AP-008`). Secrets: private SSH and host keys, cloud and service credentials (AWS, Google Cloud, Azure, Kubernetes, Docker, `.netrc`, `.git-credentials`, `.pgpass`, `.my.cnf`) and `.env` files that accounts other than the owner can read (`DG-AP-010` to `DG-AP-012`); their contents are never read, only their names and permissions. The server adds `DG-AP-020` for an SSH key trusted on 3 or more machines, from the fingerprints the agents send. The scan's tab shows each finding as a chain, such as `deploy > docker group > root`. It reads, at the lowest CPU priority, and took about a tenth of a second on a test machine. See [Attack paths](https://docs.deaconguard.io/usage/attack-paths). Needs agent 1.26.0 or later.
- **Attack paths notifications:** a channel that ticks **Attack paths** hears about each new high or critical finding of the check.

## [1.25.0] - 2026-11-01

### Added

- **Web site checks.** `deaconguard web check URL...`, `deaconguard net scan --web`, and a new **Check every web site found** option on the dashboard's network targets check web sites as a visitor who isn't logged in sees them: published `/.git/HEAD`, `/.env` and `/.svn/entries` files, public server status, PHP information, Spring Boot environment and Prometheus metrics pages, CORS that trusts any origin with cookies, plain HTTP that doesn't redirect to HTTPS, HSTS, cookies without `Secure`, `HttpOnly` or `SameSite`, missing `Content-Security-Policy`, framing protection and `nosniff`, directory listing, and headers that name a software version (16 rules, `DG-WEB-001` to `DG-WEB-016`). A published file counts only when its content looks like that file, so sites that answer every address aren't reported. Only GET requests are sent, one at a time and about 15 for each site; `--no-paths` (and the dashboard's matching option) leaves out the paths. Nothing is crawled, logged into or submitted. The target's page lists each site checked, and new high and critical findings send **New network findings** as before. See [Web sites](https://docs.deaconguard.io/usage/network#web-sites).

## [1.24.0] - 2026-11-01

### Added

- **DISA STIG rules on the Linux baseline.** On Ubuntu 22.04 and 24.04 and on RHEL 8 and 9 (also used for Rocky Linux and AlmaLinux), each baseline control names the rules of the machine's DISA STIG that it checks, such as `V-257985`: 53 of the 72 controls check at least one rule. Where the STIG asks for more than the control, such as passwords of 15 characters where the control asks for 12, the control says so, and a passed control doesn't count the rule as passed. The rule IDs are on the audit's page, in its JSON, and in reports (PDF, HTML, and a **DISA STIG** column in CSV and Excel). The **Compliance** card and reports have a **DISA STIG** framework listing each rule a control checks, with its title, as met, not met or **Partly checked**. It's DeaconGuard's mapping for guidance, not a STIG assessment. Earlier audits show the rules too, and agents need no upgrade. Mapped to the Ubuntu 22.04 STIG V2R10, Ubuntu 24.04 STIG V1R7, RHEL 8 STIG V2R9 and RHEL 9 STIG V2R10. See [DISA STIG](https://docs.deaconguard.io/usage/compliance#disa-stig).

## [1.23.0] - 2026-11-01

### Added

- **Agents to upgrade are pointed out.** The server compares each agent's version with its own. On the **Agents** page, an older agent's version shows **Upgrade to** the server's version, and a note above the list says how many agents are older, which checks they can't run until they're upgraded, and the command that upgrades them, keeping their enrollment; for agents in Kubernetes, it says to upgrade their Helm release or Kustomize image tag. An older agent's host page says the same. `deaconguard host list` shows each agent's version, marks the older ones and prints the command. Agents of 1.23.0 and later also log it once when their server is newer. A development build of the server doesn't compare. See [Which agents to upgrade](https://docs.deaconguard.io/installation/upgrade#which-agents-to-upgrade).

### Fixed

- The server could count a parsed advisory feed as smaller than it is when an older feed was dropped to make room for it, and then keep it although it was over the memory budget for parsed feeds.

## [1.22.0] - 2026-11-01

### Added

- **Host changes**, a new check (`changes`): it records the ports open to the network, login accounts, administrators, enabled services and, with root, sudoers rules, SSH keys (as fingerprints) and scheduled jobs, and reports what changed since the machine's previous scan that ran it. A new account with UID 0 is critical; a new port open to the network, administrator, sudoers rule or SSH key for root is high; a new account, other SSH key, service or scheduled job is medium; anything removed is low. The first scan is the baseline. Passwords and tokens in scheduled jobs and sudoers rules are masked before they leave the machine, and each line is compared by its hash. The check takes about a tenth of a second and reads no folders. See [Host changes](https://docs.deaconguard.io/usage/host-changes). Needs agent 1.22.0 or later.
- **Host changes notifications:** a channel that ticks **Host changes** hears about each medium, high or critical change.

## [1.21.0] - 2026-10-31

### Added

- **A Kubernetes cluster is one entry**, with what it runs beneath it. On **Hosts** and **Agents**, a cluster is marked **Kubernetes** and its node agents' hosts are listed under it, marked **Node**; a node's page links back to its cluster. The cluster's page has a summary (nodes, namespaces, pods, critical and high vulnerabilities, misconfigurations, malware) and tabs: **Workloads**, a tree of namespace > workload > pod > container where each level adds up the problems under it, each pod links to its node and each container shows its image, its vulnerabilities and any malware in the files it wrote; **Nodes**, with each node's status, system, node agent and problems; **Images**; and **Cluster settings**. The cluster agent now lists the cluster's nodes, namespaces and pods (up to 5000 pods); containers are matched to the node agents' **Running containers** and malware results by the container's ID, so this works with node agents from 1.19.0.
- **Revoking a token can disconnect the machines it enrolled.** The revoke dialog lists them, with **Also disconnect them** ticked: their agents are refused from then on and log who disconnected them, when and why, a running scan of theirs fails, and their hosts stay with their scans, marked **Disconnected** with the reason. Enrolled again with a new token, a disconnected machine comes back as the same host. The **Enrollment tokens** list shows the hosts each reusable token enrolled.
- **Remove revoked tokens**, on the **Enrollment tokens** list, removes every revoked token from it.

### Changed

- A refused enrollment token says why: revoked (and when), expired (and when), a one-time token already used, or unknown to this server. In Kubernetes, the agent's advice matches: only a used one-time token is told that the chart's agents need a reusable one.
- The server records which token enrolled each agent (database schema 29). Agents enrolled before are matched to their token where that is certain.
- Malware found in a container's files records the container's ID as well as its name.

## [1.20.3] - 2026-10-31

### Fixed

- **The server could run out of memory in a container** while it checked images on several Ubuntu releases in a row, as a cluster scan does: with Helm's 1 GiB limit, Kubernetes stopped it (OOMKilled). The server now tells the Go runtime the memory limit it runs under (a container's, or a systemd unit's `MemoryMax`), so memory is collected before the limit is reached, and it lets go of a parsed feed before it reads another one that wouldn't fit beside it, rather than after. Checking Ubuntu 20.04 to 26.04 and Debian 12 back to back under 1 GiB now peaks at 817 MB instead of 936 MB and settles at 640 MB instead of 889 MB. `GOMEMLIMIT`, when set, still wins.
- Under a memory limit lower than 1 GiB, parsed feeds take at most 40% of it by default, instead of 400 MB.

## [1.20.2] - 2026-10-31

### Added

- **One enrollment token for the chart's agents:** the Helm chart's new `enrollment.existingSecret` (or `enrollment.token`) gives one token to every agent the release runs, the node agents and the cluster agent. `agent.enrollment` and `cluster.enrollment` still work, as overrides; left empty, both use `enrollment`.
- **Enroll a machine > Kubernetes** on the Agents page: a reusable token for the server's address inside the cluster, with the `kubectl` command for the secret and the Helm values to use it.

### Changed

- The chart's notes after `helm install` and `helm upgrade` say which secret each agent reads, warn when agents share one that its token must be reusable, and, when no token is set, give the commands for one secret for all of them.
- An agent in Kubernetes that can't enroll says why: a token another agent already used (it must be reusable, as the chart's agents share it), or a server address pods can't reach (use `https://SERVICE.NAMESPACE.svc:8444`).
- The **Many machines** option no longer shows Kubernetes commands; **Kubernetes** does.

## [1.20.1] - 2026-10-31

### Changed

- **Cluster images come from the node agents first:** a build a node agent's Running containers scan read in the last day is taken from that scan, matched by digest, instead of being downloaded from its registry again; only the others are read from registries. With the node agent on every node, a cluster scan downloads nothing. A restarted server finds the node agents' recent scans in its database. The scan's notes say how many images came from each.

### Added

- `server.clusterImageRegistry: false` in the Helm chart, or `DEACONGUARD_CLUSTER_IMAGE_REGISTRY=off`, stops the server reading cluster images from registries at all.

## [1.20.0] - 2026-10-31

### Added

- **Running images of clusters:** each dashboard scan of a cluster also checks the images its pods run, on the server, as image scans do, so clusters without the node agent (EKS on Fargate, GKE Autopilot) get their images' vulnerabilities too. The cluster agent sends the digest of each build the pods run, so that build is checked, not the tag's current one; each image with vulnerabilities to fix or known to be exploited is a finding naming the namespaces and pods that run it, notified as New cluster findings. Private registries use the logins on the Images page.

### Changed

- Cluster image checks stay light: each build is read once and kept for a day (failures for an hour), one image at a time, at most 10 new images per scan within 10 minutes and 100 in all, so later scans and Scan when the cluster changes take about a second.

## [1.19.0] - 2026-10-31

### Added

- **Malware in containers:** the malware, Basic and Advanced antivirus checks now also scan what each running container wrote since it started, on Docker, Podman and Kubernetes nodes alike: its writable layer and its Kubernetes emptyDir volumes, where webshells, miners and dropped tools land. Findings name the container (`namespace/pod/container` on Kubernetes) with the path inside it, and malware notifications list the containers. The image's own files and other volumes are left out. The scanners never follow a link inside a container's folders, and nothing in a container is run.
- Crypto miners and other suspicious processes found by the malware check are named after the container they run in.

### Changed

- **Lighter antivirus scans:** ClamAV scans every folder, the machine's and the containers', in one run, loading its signatures once; the YARA rules are compiled once per scan instead of once per folder, about a fifth of the time and a third of the memory per folder. Both run at the lowest disk priority as well as CPU priority, and folders a container left empty are skipped.
- The Kubernetes installation page sets out the server, the node agent and the cluster agent, and who checks what in your pods.

### Fixed

- The FAQ said container contents aren't scanned; the Running containers check has done so since 1.2.0.

## [1.18.0] - 2026-10-30

### Added

- **Notifications for running containers:** a containers scan now sends **Known exploited vulnerabilities** and **New critical vulnerabilities** when the images running on a host have ones its previous containers scan didn't, by image: a container started again from the same image isn't news. Before, containers scans sent nothing.
- **New configuration findings:** a new event for medium or worse findings of the security configuration check that its previous run didn't have, such as SSH starting to accept passwords.
- **Scan results:** a new event, off unless ticked, that sums up every host scan or audit when it finishes, a line per check, even when nothing is found.
- The digest counts the running containers' images and their known exploited and critical vulnerabilities with a fix.
- **Host names:** give a host a name of your own, shown instead of its machine's hostname (such as `ip-10-92-0-178` on EC2) on the dashboard, in reports, logs and notifications: **Rename** on the host's page, `DEACONGUARD_NAME` or `--name` when enrolling, or `{"name": …}` through the API. The hostname stays visible under it, and the name stays when the hostname changes. Database schema 28.
- The API reference lists the notification and maintenance window endpoints.

### Fixed

- An agent running a long scan, such as an audit, was reported as offline after 2 minutes, and came back when the scan finished. The server now waits while it runs a scan; if the agent never finishes it, the scan fails as before. Scan progress and results also count as checking in.

## [1.17.1] - 2026-10-30

### Fixed

- The access log leaves out Kubernetes health checks (requests from `kube-probe`), as it does agents' and the dashboard's routine polls, unless they fail. They added about eight lines a minute to `kubectl logs`.
- A parsed feed's 30 minutes without a scan count from when its parse finishes, not from when it starts. This also fixes a test that failed on slow machines.

## [1.17.0] - 2026-10-29

### Added

- **Access log:** `deaconguard serve --access-log`, `DEACONGUARD_ACCESS_LOG=1`, or the Helm value `server.accessLog: true` writes a line to standard output for each request, as `ACCESS GET /api/summary 200 38ms user=admin ip=203.0.113.7`: method, path (never the query string), status, duration, account and client address. Agents' job polls and the dashboard's sudo-prompt polls are left out unless they fail.

### Changed

- Each server line on standard output starts with its level (`INFO`, `WARNING`, `ERROR`), and "Press Ctrl+C to stop." is printed only when the server runs in a terminal, not under systemd or in a container.
- **Scans no longer read large advisory feeds again each time.** The server reads Ubuntu's, Debian's, Red Hat's, AlmaLinux's, Oracle Linux's and SUSE's feeds, and Rocky Linux's and Fedora's updateinfo, once per download and keeps them parsed for the scans that follow, of machines and images alike. A second scan of an Ubuntu 24.04 machine or image no longer spends several seconds of CPU (half a minute on a small server, which the High CPU log line from 1.16.0 found) reading Canonical's OVAL: it takes about 70 ms. Parsed feeds take up to about 400 MB, the least recently used going first, and go after 30 minutes without a scan; `DEACONGUARD_FEED_CACHE_MB` or the Helm value `server.feedCacheMB` changes it, and `0` turns it off. The Ubuntu feed is also kept in less memory: repeated values once, and no spare room.

### Fixed

- When an Amazon ECR key may not list repositories, Browse says which permissions to add and shows AWS's own reason, without the misleading advice to check the login.

## [1.16.0] - 2026-10-29

### Added

- **Finding out why the server is busy:** the Logs page and the server's standard output now record requests that take more than 2 seconds, with the CPU the server used meanwhile, and a watchdog that, when the server keeps more than one core busy for 30 seconds, logs which parts of DeaconGuard's code the time went to and which requests were running. Admins can also download a 30-second CPU profile from the Logs page (`GET /api/diagnostics/cpu`).
- The **Vulnerabilities over time** chart shows a day's numbers by severity in a box at the pointer, marks each band, works with touch, and says when nothing changed over the period.

### Fixed

- The dashboard's vulnerability counts read every finding of every scan a host kept, finding its latest scan again for each one; they now find each host's latest scan once. For a host with about 12,000 findings over 10 scans, the dashboard summary's queries take about 40 ms instead of 250 ms, and no longer grow with the scans kept.

## [1.15.0] - 2026-10-29

### Added

- **Push times from more registries:** repository watches and the browse dialog get each tag's push time and digest from Google Artifact Registry and gcr.io (in the registry API's answer), Azure Container Registry (its own API, with the registry login), Quay (its API; private repositories with `$oauthtoken` and an OAuth token), Harbor (its API, with the registry login) and GitLab (its GraphQL API; private projects with a `read_api` token), so the newest tags are the most recently pushed ones. Harbor, a self-hosted Quay and a self-hosted GitLab are recognised by asking the host, once an hour; GitLab only on hosts named for it. Browsing a Harbor login lists its repositories. When a registry's own API fails, the registry API lists the tags as before, and the browse dialog and the server log say why.

## [1.14.0] - 2026-10-29

### Added

- **Docker Hub and GHCR say when each tag was pushed:** a repository watch and the browse dialog list Docker Hub tags through Docker Hub's API (public repositories without a login, their 1,000 most recently pushed tags; private ones, and up to 2,500 tags, with a login), and GHCR tags through GitHub's packages API with a GHCR login, so the newest tags are the most recently pushed ones, as on Amazon ECR, and their digests come with the listing. Browsing a Docker Hub login lists its namespace's repositories, and a GHCR login its user's and organizations' packages, which the registry API refused. When either API fails, the registry API lists the tags as before, and the browse dialog and the server log say why.

## [1.13.0] - 2026-10-29

### Added

- **Repository watches order tags by build time** on registries that don't say when a tag was pushed, such as GHCR, GitLab, Harbor or a self-hosted registry: the first check, and tags that appear at the same check, go by when each image was built (the `created` time in its config), then by version. Tags named by commit, such as `main-3f9c2a1`, now come in build order. The watch dialog's preview orders the matching tags the same way and shows when each was built. Docker Hub, which limits reads, stays in version order.

## [1.12.0] - 2026-10-29

### Added

- **Browse a registry:** **Browse** next to a registry login lists its repositories (through the ECR API for Amazon ECR, the registry API's catalog elsewhere) and a repository's tags, newest first, to scan a tag's image.
- **Watch a repository:** scan each new or re-pushed image in a repository whose tag matches a pattern (a regular expression, previewed against the existing tags), keeping the newest 1 to 20 rescanned daily. Checked every 15 minutes, or at once with **Check now**; on Amazon ECR by push time. ECR keys need `ecr:DescribeRepositories` and `ecr:DescribeImages` for this. The database moves to schema 27.
- **Reports of new pushes:** a new notification event, **Image scan reports**, sent when the scan of a watched repository's new push finishes: counts by severity, known exploited and fixable, what changed since the previous build (new and fixed CVEs), the 5 most urgent vulnerabilities and a link. Each watch chooses which pushes it reports (every one, a minimum severity, known exploited only, or none) and to which channels.
- **A repository's page:** a watched repository's builds, newest first, with what each scan found, and a chart of vulnerabilities by build.
- **History per watch:** a watch keeps the newest 50 images it added (up to 500), with their scans, and removes older ones. Images added by hand are never removed.
- The Images page groups the images a watched repository added under it, has a search box, and shows 50 rows a page. Browsing a registry shows 100 repositories or tags a page, and the filter searches all of them.
- Long error messages on the Images page have **Show all**, so they can be read whole.
- **Check a registry login:** **Check** next to each login on the Images page logs in to the registry the way `docker login` does and says whether it works, why not in plain words (such as an AWS secret access key that doesn't belong to its access key ID), or that the registry doesn't ask for a login. Saving a login checks it too.

### Fixed

- An image's "Can't check for new builds" message stayed for up to 15 minutes after its registry's login was fixed. Saving a login now clears it for that registry's images and checks their tags at once, and a scan that succeeds clears it too.
- Spaces and line breaks pasted around an AWS access key are removed; they made AWS refuse the signature.
- Card headers keep their button beside the title when the description is long.

### Security

- Updated `golang.org/x/net` to 0.62.0 for GO-2026-6860 (quadratic complexity in HTML parsing, reached by the Amazon Linux advisory parser).

### Changed

- The ECR login's hint and the Images docs give the least IAM permissions DeaconGuard needs: `ecr:GetAuthorizationToken`, `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`.

## [1.11.1] - 2026-10-25

### Fixed

- **Exploit data on cloud servers:** when CISA's site refuses the Known Exploited Vulnerabilities download, as it does for some cloud providers' addresses such as Hetzner's (HTTP 403), the server takes the same catalog from CISA's copy on GitHub (`cisagov/kev-data`). Before, findings lost their "known exploited" marks there. Allow `raw.githubusercontent.com` if the server's outbound traffic is limited.

### Changed

- **Documentation:** the Kubernetes page's **With Traefik** section has steps for k3s/RKE2, Traefik's own Helm chart and a load balancer in front; **Agents outside the cluster** compares the agent Service and the agent route, and explains `externalTrafficPolicy` for agents; a **Troubleshooting** section covers the dashboard and agents. The README gives agents' default port as 8444.

## [1.11.0] - 2026-10-25

### Added

- **Helm, with Traefik:** `server.ingress.traefik.enabled` creates the `ServersTransport` and Service annotations Traefik needs to reach the dashboard (without them it answers 404), and `.allowSourceRanges` an IP allow list for it. `server.agentRoute` brings agents outside the cluster in through Traefik on port 443 with TLS passed through, instead of a load balancer on 8444. Both are off by default.
- **Documentation:** a **With Traefik** section on the Kubernetes page, including the `externalTrafficPolicy: Local` setting Traefik needs to see client addresses.

### Changed

- Updated lucide-react (dashboard icons) and the release workflow's cosign installer (3.10.1, cosign 2.6.1).
- The maintainer's GitHub account is now `shellctl` (CLA allowlist and MAINTAINERS.md).

## [1.10.0] - 2026-10-24

### Added

- **Helm:** `server.agentService.externalTrafficPolicy` (`Local` keeps each agent's own address in the server's logs and audit log), `.loadBalancerClass` (which load balancer implementation answers, when a cluster has several) and `.nodePort` (a fixed node port instead of a random one).

### Changed

- **Documentation:** a new **Reaching the agent port** page (Security) covers machines outside the server's network: in the same private network, in another data centre or cloud, or over the internet, what `loadBalancerSourceRanges` does, and `server.agentService` values with the firewall steps for your own data centre (k3s ServiceLB, MetalLB), Hetzner, AWS, Azure, Google Cloud, DigitalOcean, Akamai/Linode and Oracle Cloud.
- **Documentation:** the Kubernetes page shows how to install and upgrade with Flux (`OCIRepository` and `HelmRelease`), Argo CD (an `Application` from the OCI chart) and CI/CD pipelines (`helm upgrade --install -f`), keeping secrets out of Git.
- **Documentation:** the Upgrade page is the same for every release, and a new **Upgrade notes** section has a page per release, from 1.0.0: what's new, what to do before upgrading, and what applies to Kubernetes, the install script and Docker Compose, and known issues. The docs check requires notes for every release of the last ten minor lines.

## [1.9.2] - 2026-10-24

### Fixed

- **Helm upgrades with `--reuse-values`** from an earlier release failed with the 1.9.0 and 1.9.1 charts (`nil pointer evaluating interface {}.enabled` at `server.agentService.enabled`), and from 1.4.0 and earlier at `cluster.enabled`: `--reuse-values` renders the new chart with the old release's values, which lack settings added since. The chart now fills in any missing setting from its own defaults (a value you set is kept), so the documented upgrade works from every release, and CI renders the chart that way against every earlier release.
- **The Upgrade page** now upgrades with `--reset-then-reuse-values`, and upgrades the agent release only if you installed one (`helm list -A` shows them); before, it upgraded `deaconguard-agent` unconditionally, which fails where there is none.

## [1.9.1] - 2026-10-23

### Fixed

- **Docs:** the README showed the architecture diagram from before 1.9.0, with the dashboard and agents both on 8443; it now uses the same diagrams as the docs, with 8443 for people and 8444 for agents. Next to the install command, the README, Quick start and Install script pages say which ports the server listens on, and show `--agent-listen` to change the agent port or turn it off. No change to DeaconGuard itself.

## [1.9.0] - 2026-10-23

### Added

- **Helm: a Service for agents outside the cluster.** `server.agentService.enabled=true` adds `deaconguard-agents`, a `LoadBalancer` with only the agent port, 8444, with its own annotations (such as an internal load balancer) and `loadBalancerSourceRanges`, so machines outside the cluster can enroll while the dashboard's port stays inside.
- **Enroll a machine warns about loopback addresses.** A server address of `127.0.0.1`, `localhost` or `::1` gets a warning that only an agent on the server's own machine can reach it, and `deaconguard token create` says the same. With the Helm chart or Kustomize, a dashboard opened through `kubectl port-forward` suggests the cluster's agent address, `https://deaconguard.deaconguard.svc:8444`, instead of `127.0.0.1`.

### Changed

- **Agents get a port of their own, 8444, with the install script too,** as with the Helm chart, Kustomize and Compose: people use 8443, agents 8444, on every install. A new server listens on both. Upgrading a server set up by the install script adds 8444, unless you chose another agent port, chose `--agent-listen off`, or something else uses 8444; 8443 keeps answering agents, and each agent moves to 8444 by itself once it can reach it. Allow 8444 from your machines' networks. To keep one port: `sudo deaconguard setup server --agent-listen off`, which later upgrades remember.

### Fixed

- **A Kubernetes server without its admin secret waits for it** instead of restarting in a loop: it serves a page, and logs, saying which secret to create, keeps the health checks passing, and creates the first account once the secret is mounted.
- An agent that moved to the agent port goes back to the address it came from (or the same host on 8443) when that port has stopped answering for two minutes, as after `--agent-listen off`, and moves to it again if it returns. Before, it kept trying the closed port.
- A server that couldn't start records why, and the dashboard's notice says so (**The server couldn't start**: the reason) instead of guessing that the machine ran out of memory.

## [1.8.1] - 2026-10-23

### Added

- **End-of-life releases in containers and images:** a container or image on a release that has ended, such as Debian 10 or 11, Alpine before 3.18, CentOS Linux, CentOS Stream 8, Amazon Linux 2, openSUSE Leap before 15.6 or Fedora before 40, gets a high finding, `DG-EOL-001`, with the release, when it ended and what to rebuild on, an **End of life** badge, and a count in the **End-of-life OS** tile. Before, it only said "Packages not checked: unsupported Debian release", and a container with no vulnerable libraries looked as if it had nothing to fix. A machine on such a release still isn't scanned, but the error now says when the release ended and what to upgrade to.

### Changed

- An image scan with `--fail-on high` (or lower) now fails on an image whose release has ended.

### Fixed

- The **Running containers** check is **partial**, not complete, when a container's packages or libraries couldn't be checked, such as when the server can't reach the advisory feeds or OSV. Before, those containers were counted as having 0 vulnerabilities. The summary and each container say what wasn't checked.
- A server test failed in the days around a daylight saving change: it expected a daily schedule's next run exactly 24 hours later in UTC.

## [1.8.0] - 2026-10-22

### Added

- **macOS:** DeaconGuard scans Macs, macOS 10.15 and later. The package check reports whether the Mac's macOS release still gets security updates (from endoflife.date), each newer version of its release (high), and the updates the Mac has already found but not installed (`softwareupdate --list --no-scan`). The audit checks a new **macOS baseline** of 18 controls (`MACOS-01` to `MACOS-18`): FileVault, System Integrity Protection, Gatekeeper, XProtect's age, the firewall and stealth mode, Remote Login, Screen Sharing and File Sharing, the guest account and automatic login, the update settings, waiting updates and network time, reading configuration profiles (MDM) before local settings. The controls map to NIST 800-53, PCI DSS, HIPAA and ISO 27001. A Mac enrolls as a new kind of host, `mac`, which runs only these checks; `deaconguard scan --local` and `audit --local` work on a Mac too.
- **The agent on a Mac:** the install script installs the agent on macOS with the same command as on Linux. It checks the macOS archive's signature with cosign for macOS, installs `deaconguard` to `/usr/local/bin`, and `deaconguard setup agent` starts the launchd daemon `io.deaconguard.agent` as root, logging to `/var/log/deaconguard-agent.log`. A Mac agent whose host is removed stays stopped.
- **Containers in the dashboard:** the **Running containers** tab shows totals (running, stopped, images, vulnerabilities, known exploited, end-of-life releases) and a row per container with its state, start time or exit code, restarts, image and image ID, OS and its support, contents, vulnerabilities by severity, and the user it runs as. Opening a container shows its command, user, privileged or not, network, published ports and times, and **every vulnerability in it as a tree**: OS packages, and each library folder or lock file inside the container, then each package with the version that fixes it, then its vulnerabilities, filtered to those with a fix or known to be exploited, or grouped by severity. Image pages show the same tree. The flat findings list names each finding's container, image and path inside the container.
- **Stopped containers:** agent 1.8.0 lists stopped containers too (`ps -a`), with their exit code; they are marked as not checked, since they have no files to read, and point to scanning their image. It also sends each container's state, times, restart count, user, privileged, network, ports and command, and reads the user its main process runs as. Agents before 1.8.0 still work; their containers show without these details.
- **Go programs:** the library check, the running-container check and image scans read the build information in compiled Go programs (Go 1.18 and later): the Go version, checked against OSV as the module `stdlib`, and every module the program was built with. A program built with an old Go is reported for Go's own vulnerabilities, such as the compromised eMudhra CA keys (GO-2026-6809). Programs are read as files, never run, and image layers are read as they stream, without holding programs in memory. On machines, and in images with a package database, the distribution's folders (`/usr/bin`, `/usr/lib` and the like) are left to the package check.

### Changed

- A container's result keeps **all** its vulnerabilities (`vulnerabilities`, the 1,000 most urgent), not only those with a fix or known to be exploited (`findings`, still at most 300). Library and container findings carry `container`, `image`, `source`, `package`, `version`, `ecosystem`, `fixed`, `fixable`, `exploited` and `paths` in the API.
- A container on a release DeaconGuard doesn't support says **OS packages not checked** instead of "None found".

### Fixed

- The host's **Application libraries** check no longer reads container storage (`/var/lib/docker`, `/var/lib/containerd`, `/var/lib/containers`, `/var/lib/kubelet`, k3s's and RKE2's containerd, Docker's snap, rootless Podman). Image layers there were reported as the machine's own libraries, under paths like `/var/lib/containerd/…/snapshots/9/fs/…`, without the container they belonged to; the Running containers check reports them under each container instead.

### Security

- DeaconGuard needs Go 1.26.10 or later to build, so no build lacks Go's fix for the compromised eMudhra intermediate CA keys (GO-2026-6809, CVE-2026-111943): `crypto/x509` refuses certificate chains through them. Release 1.7.0 was already built with Go 1.26.10; 1.6.0 and earlier were built with Go 1.26.9, so on them a forged certificate could intercept the server's HTTPS to advisory feeds, OSV, registries or an identity provider. Agents' connections to the server pin its key and weren't affected. Upgrade to 1.7.0 or later.
- **Single sign-on with Google:** with **Allowed email domains** set, a Google sign-in must also come from an account that one of those Google Workspace domains manages (the ID token's `hd`), as Google advises. Before, a personal Google account with a verified address at an allowed domain could sign in.

## [1.7.0] - 2026-10-20

### Added

- **Passkeys:** on **My account**, add passkeys (WebAuthn) kept on the device, a phone or a password manager, then choose **Sign in with a passkey**: a fingerprint, face or device PIN, with no password or code. A passkey counts as two-step sign-in, by itself or as the second step after the password, and also meets **Require it**. Only the public key is stored; DeaconGuard checks ES256, EdDSA and RS256 signatures itself, needs user verification, and refuses a passkey whose counter goes back. Passkeys need the dashboard on a name with a trusted certificate. Resetting an account's two-step sign-in, on the Accounts page or with `user mfa-reset`, removes its passkeys too. The database moves to schema 25.
- **Single sign-on:** **Settings → Single sign-on** connects an OpenID Connect provider, such as Microsoft Entra ID, Google, Okta, Keycloak, Authentik or Dex, and the sign-in page offers it next to passwords. Accounts are made at the first sign-in, named by the verified email or the username, and linked to the provider's ID for the person; they have no password. Sign-in can be limited to email domains or groups, and admin and operator groups set roles at every sign-in. DeaconGuard uses the code flow with PKCE, state and nonce, and checks ID tokens itself (RS256, RS384, RS512, PS256, ES256, ES384). The database moves to schema 26.

## [1.6.0] - 2026-10-20

### Added

- **TLS checks:** `deaconguard tls check HOST[:PORT]...` checks a TLS service with handshakes only: a certificate expired or expiring within 14 or 30 days, untrusted or for another name, a short key or a SHA-1 signature; TLS 1.0 or 1.1 accepted, TLS 1.3 missing; 3DES or RC4 accepted, and suites without forward secrecy.
- **Network scans:** `deaconguard net scan TARGET...` finds open TCP ports on addresses, ranges and names you own, with each service's greeting, web server header or TLS, and reports exposed databases, caches and brokers, the Docker API without TLS, kubelets and etcd, cleartext logins, and SMB or Remote Desktop. `--tls` checks each TLS service it finds. Plain TCP connects, 64 at a time, at most 4096 addresses per scan. Run from outside your network, it shows what the internet sees.
- **Network in the dashboard:** a new **Network** page keeps network targets (addresses, ranges up to a /20 and names, at most 4096 addresses each) that the server scans itself, hourly to weekly or on **Scan now**, with each target's open ports, services, TLS and findings, and its newest 20 scans. Admins add and change targets; operators scan them. The database moves to schema 24.
- **New network findings** notifications: critical and high findings a network target's previous scan didn't have, as a new event, `exposure`.

### Changed

- SARIF reports of config and cluster scans carry each finding's DISA STIG IDs as a `stig` property too, besides naming them in the message.

## [1.5.0] - 2026-10-19

### Added

- **Kubernetes clusters:** `deaconguard kube scan` checks a running cluster through the Kubernetes API, read-only (list and get, no secrets). It covers workloads and RBAC with the manifest rules; namespaces with pods but no NetworkPolicy or no enforced Pod Security Standard; the Kubernetes version past its end of life or behind its latest patch (from endoflife.date); Kubernetes' own CVEs (from OSV, sending only the version); and, where the API server runs as a pod (kubeadm), its authorization, anonymous access, audit log, encryption of secrets and profiling. `--images` reads each running image from its registry and reports those a newer build fixes. Kubernetes' own objects are left out unless `--include-system`. It logs in with the kubeconfig (certificates, tokens, exec plugins such as EKS, GKE and AKS logins) or, in a pod, its service account. A read-only ClusterRole, without secrets, is in the docs.
- **Clusters in the dashboard:** the Helm chart's cluster agent (`cluster.enabled=true`) checks the cluster it runs in, as one unprivileged pod with that read-only role, and enrolls with a token like a machine's agent. The cluster appears on **Hosts** as a Kubernetes cluster and runs a new check, **Kubernetes**, from **Scan now** or a schedule; the server adds the version's support and CVEs to what the agent read. Machines can't run the Kubernetes check and clusters can't run the others; a schedule runs on each host the checks that apply to it. The database moves to schema 23 (a host's kind).
- **Scan when the cluster changes:** the cluster agent watches workloads, roles, namespaces and network policies through the API, and the server checks the cluster within about a minute of a change a scan would see (not rollouts or restarts), at most once a minute. Turn it on from the cluster's page. A count the server defers is kept by the agent for later, for new containers too.
- **New cluster findings** notifications: critical and high findings a cluster's previous scan didn't have, as a new event, `cluster`.
- **Admission warnings:** `cluster.admission.enabled=true` makes the cluster agent a validating webhook in warn mode: `kubectl apply` shows DeaconGuard's findings for each workload and role, at or above `cluster.admission.severity`, and nothing is blocked (`failurePolicy: Ignore`). The chart makes and keeps its certificate.
- **DISA Kubernetes STIG:** findings of rules that check what a DISA Kubernetes STIG (V2R6) rule checks name it, such as V-242390, in their detail and in JSON and SARIF. Two rules come from the STIG: workloads in the `default` namespace (V-242383) and the Kubernetes dashboard installed (V-242395).

## [1.4.0] - 2026-10-19

### Added

- **Images in pipelines:** `deaconguard image scan` also reads a `docker save` or `podman save` archive (gzip-compressed or not), an OCI image layout (a folder or a tar, with `--platform` for several platforms), or a folder (`dir:`): an unpacked image, a chroot or a project with lock files. Archive layers are checked against their digests; links in a folder are never followed outside it. Prefixes `docker-archive:`, `oci:` and `dir:` say which; without one, DeaconGuard looks.
- **Reports for CI:** `--format sarif` (SARIF 2.1.0 for GitHub code scanning and others, with `security-severity`), `--format junit` (a test case per vulnerability; those at or above `--fail-on` fail), `--format cyclonedx` and `--format spdx` (the image's SBOM), and `--format json`, which now lists every vulnerability with `fixable` and `known_exploited`. `--output FILE` writes the report to a file and keeps the summary in the log.
- **Dockerfiles and Kubernetes manifests:** `deaconguard config scan PATH...` checks Dockerfiles and Containerfiles (running as root, unpinned bases, secrets in ENV and ARG, unchecked downloads, sudo, SSH, world-writable files, no .dockerignore or HEALTHCHECK) and Kubernetes workloads and RBAC (the Pod Security Standards' baseline and restricted rules, NSA/CISA guidance such as read-only root file systems and memory limits, unpinned images, secrets in manifests, cluster-admin bindings, wildcard roles, reading secrets, escalation). Folders are walked; `-` reads `helm template` or `kubectl kustomize` output. Findings have file and line, in table, JSON, SARIF or JUnit, and `--fail-on` exits with status 4. Accept a finding with the `deaconguard.io/ignore` annotation, a `# deaconguard:ignore` comment, or `--skip`. `deaconguard config rules` lists the 31 rules.
- **GitHub Action:** `uses: Cloudopsshell/deaconguard@v1.4.0` checks an image (`scan: image`) or Dockerfiles and manifests (`scan: config`), with `fail-on`, `ignore-unfixed`, `skip`, a report in any format, an optional upload to code scanning, a registry login sent only to its registry, and the advisory data cached between runs. It installs the release it is pinned to, after checking its signature and checksum.
- **GitLab CI template:** `ci/gitlab/deaconguard.gitlab-ci.yml` has `.deaconguard-image` and `.deaconguard-config` jobs to extend: JUnit test reports, SARIF artifacts and the image's CycloneDX SBOM, in `alpine:3.22` without Docker or privileges, logging in to `$CI_REGISTRY` only. The docs have examples for Jenkins, Bitbucket Pipelines and Azure DevOps.
- **`ci/install.sh`:** installs only the `deaconguard` command for a CI job, without root, after checking the release's cosign signature and the archive's checksum.
- **`DEACONGUARD_REGISTRY`:** limits the login in `DEACONGUARD_REGISTRY_USERNAME` and `_PASSWORD` to one registry, so a CI job's login for its own registry never reaches another.
- **`--ignore-unfixed`:** `--fail-on` counts, and reports list, only vulnerabilities an update fixes or that are known to be exploited.

## [1.3.0] - 2026-10-19

### Added

- **Images in registries:** `deaconguard image scan IMAGE` reads an image from its registry (Docker Hub, GHCR, Quay, Harbor, GitLab, Artifact Registry, ACR, ECR or any registry API v2), without pulling it into Docker or running it, and checks its packages and libraries as a running container is checked. Layers are read as they download, checked against their digests, and what was read is cached by digest (at most 2 GB), so shared base layers are read once. `--platform` picks a platform of a multi-platform image, `--fail-on` exits with status 4 at or above a severity, for pipelines, and `--json` prints everything. A login for private images comes from `DEACONGUARD_REGISTRY_USERNAME` and `DEACONGUARD_REGISTRY_PASSWORD`.
- **Images page:** the dashboard checks registry images too. Operators add an image by name and platform and press **Scan now**; the server reads it, one image at a time, and keeps its last 20 scans with their digests and results. Admins save **registry logins** for private registries; the token is stored on the server and never shown again. The API has `/api/images`, `/api/image-scans/{id}` and `/api/registry-logins`. The database moves to schema 22.
- **Watch images for new builds:** a watched image (the default) has its tag checked every 15 minutes with a `HEAD` request, which downloads nothing and doesn't count against Docker Hub's pull limits, and is scanned again when the tag moves to a new build, and once a day for new advisories. New known exploited and critical vulnerabilities in an image, and failed image scans, go to the notification channels subscribed to those events. To scan right after a push, CI calls `POST /api/images/{id}/scans` with an API token.
- **Amazon ECR logins:** save an AWS access key for an ECR registry; DeaconGuard gets ECR's 12-hour registry password from the ECR API when it needs one (Signature Version 4, no AWS SDK). The docs say what to save for Artifact Registry, ACR, GHCR and Docker Hub.

## [1.2.0] - 2026-10-18

### Added

- **Running containers:** a new check, `containers`, finds the containers running on a machine (Docker, Podman, and containerd or CRI-O through `crictl`, such as Kubernetes nodes) and checks each one's OS packages against its distribution's advisories and its libraries against OSV, with its release support. Nothing inside a container is run: the agent reads each container's files itself through `/proc/PID/root` and never follows a symbolic link there, so a container can't make it read a host file. RPM-based images are read from `rpmdb.sqlite` directly; distroless images from `status.d`. Containers with the same contents are checked once. The scan's **Running containers** tab lists every container with its OS, support, vulnerabilities and what to fix in its image. It needs agent 1.2.0 or later, as root; the Kubernetes DaemonSet already qualifies.
- **Scan new containers automatically:** a per-machine setting on an agent's host page (off by default). The agent looks at the running container IDs about once a minute and tells the server when new ones start; the server then queues a Running containers scan, at most one every 10 minutes per machine and never while another of its scans is queued or running. Also `PATCH /api/hosts/{id}` with `auto_scan_containers`.
- **Alpine Linux** 3.18 and later: installed packages (`/lib/apk/db/installed`) are checked against Alpine's security database for the main and community repositories, with Alpine's own version ordering. Alpine lists only vulnerabilities it has fixed, and rates none, so each CVE's severity is its CVSS v3 score from OSV (only CVE IDs are sent), or unknown when none is published. The release lifecycle uses Alpine's published end-of-life dates. The install script still needs systemd, so on Alpine machines run the agent from the release archive or its container image.

## [1.1.0] - 2026-10-18

### Added

- **Application libraries:** a new check, `libraries`, finds the libraries applications use and checks them against [OSV](https://osv.dev). It reads npm (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, global packages), Python (installed packages and virtualenvs, `poetry.lock`, `Pipfile.lock`, pinned `requirements.txt`), Go (`go.mod`), Ruby (`Gemfile.lock`), Rust (`Cargo.lock`) and PHP (`composer.lock`). The distribution's own copies in `/usr/lib` and `/usr/share` are left to the package check. Findings have the OSV and CVE IDs, severity, fixed versions and CISA KEV and EPSS exploit data; one vulnerability listed under several IDs is shown once. Only the server talks to OSV, and it sends only library names and versions. If OSV can't be reached, the check fails rather than looking clean. Choose it in the scan dialog or with `--checks libraries`; it needs agent 1.1.0 or later and isn't part of server audits yet.
- **SBOM:** every scan can be downloaded as a software bill of materials of its OS packages and libraries, in CycloneDX 1.6 or SPDX 2.3 JSON with package URLs: **SBOM** on the scan's page, `deaconguard sbom SCAN_ID [--format cyclonedx|spdx]`, or `GET /api/scans/{id}/sbom`. Scans from before 1.1.0 have none.

### Changed

- **Documentation** now lives in the repository's `docs/` folder and is published to docs.deaconguard.io from each release.
- **Upgrading:** upgrade the server first, then the agents; an agent before 1.1.0 is refused the library check with a message saying to upgrade it. The server needs HTTPS access to `api.osv.dev` for the library check.

## [1.0.2] - 2026-10-18

### Fixed

- **Compose and Kustomize:** the files in `deploy/` now pin the image of their own release. At 1.0.1 they still deployed image 1.0.0 (the same code, so nothing behaved differently). A check in the release workflow now stops a release whose deploy files name another version.

## [1.0.1] - 2026-10-17

### Fixed

- **Packages:** the `.deb` and `.rpm` packages now depend on `ca-certificates`, and the `.rpm` recommends `ca-certificates-mozilla` for SUSE. On a minimal system without a CA bundle, the server couldn't download any advisory feed ("x509: certificate signed by unknown authority"). The install script was not affected.

## [1.0.0] - 2026-10-17

The first stable release, and the first published from this repository. DeaconGuard was developed as versions 0.1.0 to 0.19.0 before this; those releases are not republished here. Notes in the documentation such as "agents before 0.16.0" refer to them.

### Added

- **Server and agents:** one binary. The server runs without root and serves an HTTPS dashboard and API; an agent on each machine, the server's own included, scans as root, connects out to the server, and listens on nothing. Agents enroll with single-use or reusable enrollment tokens and can use a port of their own. `deaconguard serve` also runs a local dashboard for one machine without sign-in.
- **Package vulnerabilities** from each distribution's own security data, with fixed versions and what clears each finding, prioritised by known exploitation (CISA KEV), likely exploitation (EPSS), CVSS and the distribution's severity. Supported: Ubuntu 18.04 to 26.04 LTS, Debian 12 and 13, Red Hat Enterprise Linux 8 and 9, Rocky Linux, AlmaLinux and Oracle Linux 8 to 10, Fedora 40 and later, openSUSE Leap 15.6 and 16.0, SUSE Linux Enterprise 15 SP6 and later and 16, and Amazon Linux 2023. Each scan shows whether the release still gets security fixes.
- **Optional checks:** system file integrity, malware and compromise indicators, security configuration, and an antivirus scan: Basic with ClamAV, or Advanced with ClamAV and the YARA Forge core rules run by YARA-X.
- **Server audits:** a hardening audit against the 72 controls of the DeaconGuard Linux baseline, with a grade, evidence and a fix for each control, accepted risks with a reason and an expiry, a server inventory, compliance views for NIST SP 800-53, PCI DSS 4.0, HIPAA and ISO/IEC 27001, and custom policies in YAML.
- **Reports** in PDF, HTML, CSV, XLSX and JSON, with your company's branding, before-and-after comparisons, expiring share links, and a **Verify a report** page for each report's ID and fingerprint.
- **Dashboard:** hosts, tags, vulnerability trends, scan history, scheduled scans that run as root by default, maintenance windows, fix deadlines, a Logs page, light, dark and system modes, and five colour themes.
- **Accounts:** two-step sign-in with any authenticator app (can be required for everyone), Admin, Operator and Viewer roles, API tokens, and an audit log.
- **Notifications** by email, Slack, Microsoft Teams, webhooks, syslog, Splunk, Jira and ServiceNow, for newly exploited or critical vulnerabilities, malware, changed system files, failed scans, audits, offline agents, and daily or weekly digests.
- **Install and hosting:** an install script for servers and agents that verifies the release signature and installs the tools the checks use; `.deb` and `.rpm` packages and archives for Linux and macOS; a container image, a Helm chart, Docker Compose and Kustomize files; and keyless Sigstore signatures on every release.

### Changed

- **Upgrading from 0.x:** run the install script again, or install the new package, on the server first and then on each agent. The database is upgraded in place and no settings change.
- **Versions:** from 1.0.0, minor releases add features without breaking changes; anything that breaks an upgrade, the CLI, or the API needs a new major version.

### Security

- Updated excelize, the Excel report library, to a commit that fixes 15 advisories in reading workbooks (GHSA-mx22-3794-2vpv and others). DeaconGuard only writes workbooks, so none of them could be reached.

[Unreleased]: https://github.com/Cloudopsshell/deaconguard/compare/v1.47.0...HEAD
[1.47.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.36.0...v1.47.0
[1.36.2]: https://github.com/Cloudopsshell/deaconguard/compare/v1.36.1...v1.36.2
[1.36.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.36.0...v1.36.1
[1.36.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.31.0...v1.36.0
[1.31.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.30.0...v1.31.0
[1.30.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.29.0...v1.30.0
[1.29.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.28.0...v1.29.0
[1.28.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.27.0...v1.28.0
[1.27.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.26.0...v1.27.0
[1.26.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.25.0...v1.26.0
[1.25.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.22.0...v1.23.0
[1.22.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.20.3...v1.21.0
[1.20.3]: https://github.com/Cloudopsshell/deaconguard/compare/v1.20.2...v1.20.3
[1.20.2]: https://github.com/Cloudopsshell/deaconguard/compare/v1.20.1...v1.20.2
[1.20.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.20.0...v1.20.1
[1.20.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.17.1...v1.18.0
[1.17.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.9.2...v1.10.0
[1.9.2]: https://github.com/Cloudopsshell/deaconguard/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.8.1...v1.9.0
[1.8.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Cloudopsshell/deaconguard/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/Cloudopsshell/deaconguard/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Cloudopsshell/deaconguard/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Cloudopsshell/deaconguard/releases/tag/v1.0.0
