---
title: CLI reference
description: Every deaconguard command.
---

Run `deaconguard help` for this list on your machine, and `deaconguard version` for the installed version.

## Scanning

| Command | Does |
| --- | --- |
| `deaconguard host add [--allow-sudo]` | Register this machine (Linux). |
| `deaconguard host list` | List hosts, with each agent's version and how [live detection](../usage/live-detection.md) is doing on it; a cluster's nodes are listed under it, marked as following it or excluded. Marks agents older than the server and prints the command that upgrades them. |
| `deaconguard host sudo HOST_ID on\|off` | Allow or stop the deeper checks using sudo. |
| `deaconguard host remove HOST_ID` | Remove a host; for an agent host, also revoke its agent. |
| `deaconguard scan HOST_ID [--checks LIST] [--json]` | Scan a host. `LIST` is a comma-separated choice of `packages,libraries,containers,integrity,malware,config,changes,paths,secrets,quantum,docker,hardening,antivirus,yara`. |
| `deaconguard scan --local [--allow-sudo] [--checks LIST] [--json]` | Scan this machine without registering it. |
| `deaconguard report REPORT_ID [--json]` | Show a saved report. |
| `deaconguard config scan PATH... [--fail-on SEVERITY] [--skip RULE,...] [--format FORMAT] [--output FILE] [--summary FILE]` | Check [Dockerfiles, Kubernetes manifests, Terraform and CloudFormation](../usage/config-checks.md); folders are walked, and `-` reads standard input, such as `helm template` or `terraform show -json` output. Exits with status 4 at or above `--fail-on`. `--format` is `table`, `json`, `sarif` or `junit`. |
| `deaconguard secrets scan PATH... [--fail-on SEVERITY] [--skip RULE,...] [--format FORMAT] [--output FILE] [--summary FILE]` | Look for [passwords, private keys and tokens](../usage/secrets.md) in a project's files, shown masked; folders are walked, skipping `.git`, `node_modules`, `vendor` and test folders, and `deaconguard:ignore` on a line skips it. Exits with status 4 at or above `--fail-on`. `--format` is `table`, `json`, `sarif` or `junit`. `deaconguard secrets rules` lists the rules. |
| `deaconguard kube scan [--kubeconfig FILE] [--context NAME] [--include-system] [--images] [--fail-on SEVERITY] [--skip RULE,...] [--format FORMAT] [--output FILE]` | Check a [Kubernetes cluster](../usage/kubernetes.md) through its API, read-only: workloads, RBAC, namespaces, the version, the API server's settings, and with `--images` its running images. |
| `deaconguard tls check HOST[:PORT]... [--fail-on SEVERITY] [--fail-on-quantum] [--skip RULE,...] [--format FORMAT] [--output FILE]` | Check [TLS services](../usage/network.md#tls): certificate expiry, trust and name, old protocols, weak ciphers and keys, and [post-quantum key exchange](../usage/quantum.md); `--fail-on-quantum` exits with status 4 when a service has none. Handshakes only. |
| `deaconguard net scan TARGET... [--ports LIST] [--tls] [--web [--no-paths]] [--concurrency N] [--timeout D] [--max-addresses N] [--fail-on SEVERITY] [--fail-on-quantum] [--format FORMAT] [--output FILE]` | Find [open ports and exposed services](../usage/network.md#network-scan) on addresses, ranges or names you own; `--tls` also checks each TLS service and each SSH server's key exchange (with `--fail-on-quantum`, exiting with status 4 when one has no post-quantum key exchange); `--web` also checks each web site found. |
| `deaconguard web check URL... [--no-paths] [--timeout D] [--fail-on SEVERITY] [--skip RULE,...] [--format FORMAT] [--output FILE]` | Check [web sites](../usage/network.md#web-sites) without logging in: published `.git` and `.env` files, public status and debug pages, CORS, HTTPS redirects, cookies and security headers. GET requests only. |
| `deaconguard config rules` | List the [config rules](../usage/config-checks.md#rules). |
| `deaconguard image scan IMAGE\|PATH [--platform OS/ARCH] [--fail-on SEVERITY] [--ignore-unfixed] [--skip-secrets] [--fail-on-license KIND] [--fail-on-quantum] [--fail-on-unsigned] [--signed-by PATTERN] [--signature-key FILE] [--format FORMAT] [--output FILE] [--summary FILE]` | Check an [image in its registry](../usage/images.md), or a `docker save` archive, an OCI layout or a folder ([in pipelines](../usage/ci-cd.md)), without running it, with the [secrets left in its files](../usage/secrets.md) (masked; `--skip-secrets` leaves them out) and its libraries' [licences](../usage/libraries-and-sbom.md#licences). `--fail-on critical\|high\|medium\|low` exits with status 4 at or above that severity; `--ignore-unfixed` counts only what an update fixes; `--fail-on-license weak-copyleft\|strong-copyleft\|network-copyleft\|not-open-source` exits with status 4 when a library's licence is that kind or asks more; `--fail-on-quantum` exits with status 4 when its OpenSSL or OpenSSH has no [post-quantum key exchange](../usage/quantum.md#stop-a-build-that-isnt-ready). `--format` is `table`, `json`, `sarif`, `junit`, `cyclonedx` or `spdx`; `--json` is `--format json`. A registry login comes from `DEACONGUARD_REGISTRY_USERNAME` and `DEACONGUARD_REGISTRY_PASSWORD`. From 1.43.0 it says [who signed an image in a registry](../usage/images.md#who-signed-the-image): `--fail-on-unsigned` exits with status 4 without a verified signature, `--signed-by` without one by that signer (`*` stands for any text; give it more than once for several), and `--signature-key` gives the publisher's public key. |
| `deaconguard sbom SCAN_ID [--format cyclonedx\|spdx\|cbom]` | Print a scan's [software bill of materials](../usage/libraries-and-sbom.md#download-an-sbom), CycloneDX by default; `cbom` prints its [cryptography bill of materials](../usage/quantum.md#cryptography-bill-of-materials-cbom) (1.39.0 and later). |
| `deaconguard audit HOST_ID [--advanced] [--json]` | Run a [server audit](../usage/audits.md): every check and the hardening baseline, graded A to F, with the failed controls and how to fix them. `--advanced` adds the YARA antivirus scan. For an agent host, the server must be running; run it as the `deaconguard` user. |
| `deaconguard audit --local [--allow-sudo] [--advanced] [--json]` | Audit this machine without a server. |

## Setup

Run as root after installing the package; the install script runs these for you.

| Command | Does |
| --- | --- |
| `deaconguard setup server [--listen ADDRESS:PORT] [--agent-listen ADDRESS:PORT\|off] [--tls-cert FILE --tls-key FILE] [--admin-user NAME] [--admin-password-file FILE]` | Create the first account, an admin, and start the server service. |
| `deaconguard setup agent [--token-file FILE] [--name NAME] [--force]` | Enroll (asks for the token unless given) and start the agent service. `--name`, or `DEACONGUARD_NAME`, is what the dashboard shows the machine as instead of its hostname; it can be changed there later. |

## Server and dashboard

| Command | Does |
| --- | --- |
| `deaconguard serve` | Local dashboard at `http://127.0.0.1:7480`, no sign-in. |
| `deaconguard serve --listen 0.0.0.0:8443 [--agent-listen 0.0.0.0:8444] [--tls-cert FILE --tls-key FILE] [--trusted-proxy CIDR]... [--access-log]` | Server: HTTPS dashboard with sign-in; agents can enroll. `--agent-listen` gives agents a port that serves only the agent API. `--trusted-proxy`, once per proxy address or network, takes each client's address from `X-Forwarded-For` when a request comes through those proxies. `--access-log` writes a line to standard output for each request: method, path (never the query string), status, duration, account and client address; agents asking for their next job, the dashboard asking for sudo prompts and Kubernetes health checks are left out unless they fail. |
| `deaconguard user add USERNAME [--role admin\|operator\|viewer] [--password-stdin]` | Create an account; an admin unless `--role` says otherwise. |
| `deaconguard user passwd USERNAME [--password-stdin]` | Change an account's password and sign it out. |
| `deaconguard user role USERNAME admin\|operator\|viewer` | Change an account's [role](../usage/accounts.md#roles) and sign it out. The last admin keeps its role. |
| `deaconguard user mfa-reset USERNAME` | Turn off an account's two-step sign-in, the authenticator app and every passkey, and sign it out, for a lost phone or passkey when no other admin can reset it. |
| `deaconguard user list` | List accounts, with roles, two-step sign-in status and recovery codes left. |
| `deaconguard user remove USERNAME` | Remove an account and sign it out. |
| `deaconguard token create --server-url https://HOST:8443` | Create a one-time enrollment token, valid for 24 hours, and print the install command. |
| `deaconguard token create --server-url URL --reusable [--days N] [--name NAME] [--quiet]` | Create a [reusable token](../usage/agents.md#reusable-tokens) for any number of machines, for N days (1 to 365, 30 by default). `--quiet` prints only the token. |

On a server installed as a service, run `user` and `token` commands as the service user: `sudo -u deaconguard deaconguard …`. In a container, run them in it: `docker compose exec server deaconguard …`, or `kubectl -n deaconguard exec deaconguard-0 -- deaconguard …`.

## AI assistants

| Command | Does |
| --- | --- |
| `deaconguard mcp --url https://HOST:8443 [--token-file FILE] [--ca-file FILE] [--allow-scans]` | Let an AI assistant read DeaconGuard through MCP, on standard input and output (1.46.0 and later). Run by the assistant on your own computer; reads the server with an API token from `--token-file` or `DEACONGUARD_API_TOKEN`, best a Viewer one. `--ca-file` trusts the server's own certificate; `--allow-scans` lets it start scans, with an Operator token. Checks the address, certificate and token when it starts. See [Use with AI assistants](../usage/ai-assistants.md). |

## Agent

| Command | Does |
| --- | --- |
| `deaconguard agent enroll TOKEN [--name NAME] [--force]` | Enroll with the server that made the token, optionally under a [display name](../usage/agents.md#names). |
| `deaconguard agent run` | Wait for scans; this is what the `deaconguard-agent` service runs. With a token in its [environment](./environment.md#containers), it enrolls first when needed. |
| `deaconguard agent status` | Show where this machine is enrolled. |
