---
title: Docker host
description: Check how Docker itself is set up on a machine, whether its API is open to the network, and who can control it.
---

import ThemedImage from '@theme/ThemedImage';

Whoever controls Docker controls the machine: they can start a container that mounts its disk as root. The **Docker host** check (`docker`, 1.44.0 and later) looks at the engine itself: who can reach it, and the settings that decide what a container can do. What runs in the containers is the [Running containers](./containers.md) check's job.

It isn't ticked by default: choose it in the scan dialog or a schedule, or run it with:

```bash
deaconguard scan HOST_ID --checks docker
```

It takes a second or two and only reads. It never starts a Docker that is stopped: it reads the settings it would start with, and says so. On a machine without Docker it reports just that. It needs the agent 1.44.0 or later, as root.

## What you see

The host's **Docker host** tab shows the engine's version and where it listens, **who can control it**, and the **settings in force**, above the findings. The settings come from the engine itself (`docker info`), so an edit to `daemon.json` shows once Docker uses it.

<div className="screenshot">
  <ThemedImage
    alt="Docker on docker-01: it listens on port 2375 for everyone, the deploy account and the portainer container can control it, and its settings, above the first findings."
    sources={{ light: '/img/screens/docker-host-light.png', dark: '/img/screens/docker-host-dark.png' }}
  />
</div>

## What is reported

### Who can control it

| Rule | Severity | Finding |
| --- | --- | --- |
| `docker.api-open` | Critical | Docker's API listens on the network without asking for a client certificate (`tlsverify`). `--tls` alone encrypts, and still lets anyone in |
| `docker.api-local` | High | The same on `127.0.0.1`: every account and program on the machine can use it |
| `docker.socket-open` | Critical, or High for a group | Accounts outside the `docker` group can write to Docker's socket |
| `docker.socket-in-container` | High | A running container has Docker's socket, or the folder it's in. Mounting it read-only makes no difference |
| `docker.config-writable` | High | Accounts other than root can change `/etc/docker` or `daemon.json` |
| `docker.key-readable` | High | Other accounts can read a private key in `/etc/docker` |
| `docker.ports-past-ufw` | Medium | The ufw firewall is on, and containers publish ports that other machines can reach all the same: Docker's own rules come before ufw's. Not reported when the `DOCKER-USER` chain has rules of yours |

Members of the `docker` group are listed, not reported: the [attack paths](./attack-paths.md) check reports each one as a way to root.

### Settings

| Rule | Severity | Finding |
| --- | --- | --- |
| `docker.seccomp-off` | High | The system call filter is off for every container |
| `docker.insecure-registry` | Medium | Docker accepts registries without a valid certificate, other than on this machine |
| `docker.selinux-off`, `docker.apparmor-off` | Medium | The machine enforces SELinux or AppArmor, and Docker doesn't use it for its containers |
| `docker.userns` | Low | No user namespaces: root in a container is root on the machine |
| `docker.no-new-privileges` | Low | Programs in containers can gain privileges with `su`, `sudo` and other setuid programs |
| `docker.logs-unlimited` | Low | Container logs have no size limit, and can fill the disk |
| `docker.live-restore` | Low | Containers stop whenever Docker restarts. Not reported in a Swarm, which can't use live restore |
| `docker.cgroup-v1` | Low | The old cgroups version limits memory and processes less reliably |

## A safer daemon.json

This clears the low findings. Read the notes before you use it on a machine with running containers:

```json title="/etc/docker/daemon.json"
{
  "userns-remap": "default",
  "no-new-privileges": true,
  "live-restore": true,
  "log-driver": "local"
}
```

- **`live-restore`** is the easy one: `sudo systemctl reload docker` turns it on without a restart. Turn it on first, so later restarts don't stop your containers.
- **`log-driver`** and **`no-new-privileges`** need `sudo systemctl restart docker`, and apply to containers created afterwards. A container that needs `sudo` inside can have it with `--security-opt no-new-privileges=false`.
- **`userns-remap`** takes planning: Docker keeps separate storage for it, so it starts with none of the images and containers you have now (they come back when you remove the setting), and files in mounted folders need owners in the new range. Try it on a new machine first.

## Opening Docker to other machines

Don't publish the API. Docker's client works over SSH, with the accounts and keys the machine already has:

```bash
DOCKER_HOST=ssh://deploy@web-01 docker ps
```

If a tool needs the TCP API, give the engine `--tlsverify` with a CA of your own, so only clients with a certificate from it get in.

## Rootless Docker and Podman

A [rootless](https://docs.docker.com/engine/security/rootless/) engine runs as an ordinary account, so a container that breaks out has that account's rights, not root's. The check names the accounts that run one. It doesn't report a rootless engine's settings or TCP address, which is in a network of its own.

Podman has no engine running as root by default, so there is nothing for this check to look at. Docker engines inside containers, as CI runners have, are left out.
