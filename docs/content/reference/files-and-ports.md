---
title: Files and ports
description: Where DeaconGuard keeps its files, and the ports it uses.
---

## Ports

| Port | Who listens | Used by |
| --- | --- | --- |
| 8443/tcp | Server (HTTPS): the dashboard and its API | Browsers, and agents when the server has no agent port |
| 8444/tcp | Server (HTTPS): the agent API alone; on by default with the install script from 1.9.0, the Helm chart, Kustomize and Compose; `--agent-listen` changes or turns it off | Agents |
| 7480/tcp | Local mode, on `127.0.0.1` only (HTTP) | Your browser on the same machine |
| 8443/tcp in the cluster agent's pod | The [admission webhook](../usage/kubernetes.md#check-deploys-as-they-happen), only with `cluster.admission.mode` `warn` or `block` in the Helm chart; a Service in the release's namespace, not exposed outside the cluster | The cluster's Kubernetes API server |

Agents listen on nothing, except a cluster agent with admission turned on. Which port agents use with each way of installing: [Give agents their own port](../security/securing-the-dashboard.md#give-agents-their-own-port). Machines in other networks: [Reaching the agent port](../security/agent-network.md).

## Files

| Path | What |
| --- | --- |
| `/usr/bin/deaconguard` | The binary (package install); `/usr/local/bin/deaconguard` for an archive install |
| `/var/lib/deaconguard/deaconguard.db` | Server database |
| `/var/lib/deaconguard/tls/` | Server certificate and key |
| `/var/lib/deaconguard/feeds/` | Cached advisory data, and in `osv/` the OSV records for [application libraries](../usage/libraries-and-sbom.md), kept for a day, and in `layers/` what was read from [image](../usage/images.md) layers, at most 2 GB |
| `/etc/deaconguard/agent.json` | Agent's server address, certificate pin and credential; root only |
| `/usr/lib/systemd/system/deaconguard-server.service` | Server service |
| `/usr/lib/systemd/system/deaconguard-agent.service` | Agent service |
| `/etc/systemd/system/deaconguard-server.service.d/10-setup.conf` | Settings saved by `deaconguard setup server` |
| `~/.local/share/deaconguard/` | Local mode data |

In the [container image](../installation/docker.md):

| Path | What |
| --- | --- |
| `/ko-app/deaconguard` | The binary, the image's entrypoint |
| `/home/nonroot/` | The server's data (`DEACONGUARD_HOME`), on a volume: the same files as `/var/lib/deaconguard/` |
| `/host` | The agent's view of the host's root filesystem, read-only |
| `/var/lib/deaconguard-agent/agent.json` | The agent's identity, on the host (Kubernetes) or the `agent` volume (Compose) |

## Services

```bash
sudo systemctl status deaconguard-server
sudo systemctl status deaconguard-agent
journalctl -u deaconguard-server
journalctl -u deaconguard-agent
```
