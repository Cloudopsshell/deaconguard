---
title: Docker host
description: Check how Docker itself is set up on a machine, whether its API is open to the network, who can control it, and what each running container is allowed.
---

import ThemedImage from '@theme/ThemedImage';

Whoever controls Docker controls the machine: they can start a container that mounts its disk as root. The **Docker host** check (`docker`, 1.44.0 and later) looks at the engine itself: who can reach it, and the settings that decide what a container can do. From 1.45.0 it also looks at each running container started with `docker run` or Compose: what it is allowed to do on the machine. What runs in the containers, such as vulnerable packages, is the [Running containers](./containers.md) check's job.

It isn't ticked by default: choose it in the scan dialog or a schedule, or run it with:

```bash
deaconguard scan HOST_ID --checks docker
```

It takes a second or two and only reads. It never starts a Docker that is stopped: it reads the settings it would start with, and says so. On a machine without Docker it reports just that. It needs the agent 1.44.0 or later, as root.

## What you see

The host's **Docker host** tab shows the engine's version and where it listens, **who can control it**, the **settings in force**, and a table of the **running containers**, above the findings. For each container the table shows who it runs as, whether its root file system is read-only, whether it drops Docker's default capabilities, its memory limit, and the serious findings about it.

<div className="screenshot">
  <ThemedImage
    alt="The running containers on docker-01: monitor, backup, ci and shop-db-1 run as root with Docker's defaults and have concerns such as privileged and host files; runsafe, safe-app-1 and shop-api-1 run as 1000:1000, read-only, with memory limits and no concerns. Below, the first findings."
    sources={{ light: '/img/screens/docker-containers-light.png', dark: '/img/screens/docker-containers-dark.png' }}
  />
</div> The settings come from the engine itself (`docker info`), so an edit to `daemon.json` shows once Docker uses it.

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

### Running containers

From 1.45.0, with agent 1.45.0 or later. Each of these names the container, its image, and the Compose service and file that started it, and says what to change in Compose or with `docker run`:

| Rule | Severity | Finding |
| --- | --- | --- |
| `docker.container-privileged` | Critical | The container is privileged: every capability and device, and no system call filter or AppArmor |
| `docker.container-host-namespace` | High | It shares the machine's network, processes or shared memory (`network_mode: host`, `pid: host`, `ipc: host`), or, with user namespaces on, its users |
| `docker.container-capabilities` | High | It adds a capability that reaches the machine, such as `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN` or `DAC_READ_SEARCH` |
| `docker.container-unconfined` | High | It turns off the system call filter, AppArmor, SELinux or the masking of `/proc` and `/sys` with `--security-opt` |
| `docker.container-host-files` | High, or Medium when read-only | It mounts the machine's own files, such as `/`, `/etc`, `/root` or `/var/lib/docker`, or a disk device. Read-only, still enough to read password hashes and keys. Folders of your own, volumes and files like `/etc/localtime` aren't reported |
| `docker.container-secret-env` | Medium | Passwords, tokens or keys in environment variables, by the variables' names, or a URL with a password in it. Only the names are shown, never the values. `*_FILE` variables and paths aren't reported |

These five name all the containers they apply to in one finding each:

| Rule | Severity | Finding |
| --- | --- | --- |
| `docker.containers-root` | Medium | Containers run as root, and Docker has no user namespaces, so it is root on the machine |
| `docker.containers-writable` | Low | Containers' root file systems are writable (no `read_only: true`) |
| `docker.containers-capabilities-kept` | Low | Containers keep Docker's default capabilities (no `cap_drop: [ALL]`) |
| `docker.containers-no-memory-limit` | Low | Containers have no memory limit |
| `docker.containers-new-privileges` | Low | Docker has `no-new-privileges` on, and containers turn it off |

Containers that Kubernetes started are left out: the [Kubernetes](./kubernetes.md) check reads their pods. So is DeaconGuard's own agent, which needs to see the machine's processes and files; the check notes it.

## A safer Compose service

This service clears every container finding. Change the user, the folders and the limit to what your program needs:

```yaml title="compose.yaml"
services:
  app:
    image: example/app:1.4.2
    user: "1000:1000"
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    environment:
      DB_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password
    volumes:
      - app-data:/data

secrets:
  db_password:
    file: ./db_password

volumes:
  app-data:
```

- **`user`**: the image may need its folders owned by that user. Many images have a user of their own already; their documentation says which.
- **`read_only`** stops the program writing anywhere but its volumes and `tmpfs`. If it fails to start, its error names the folder it writes to: give it a `tmpfs` or a volume there.
- **`cap_drop: [ALL]`**: a program that listens on a port below 1024 as another user needs `cap_add: [NET_BIND_SERVICE]`.
- **Secrets as files**: many official images read `*_FILE` variables, such as `POSTGRES_PASSWORD_FILE`. Compose mounts each secret at `/run/secrets/NAME`. After moving a secret out of a variable, change it: the old value is in the container's settings and maybe in logs.

With `docker run`, the same is `--user 1000:1000 --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --memory 512m`. A container's settings change only when it is created again: `docker compose up -d`, or `docker rm` and `docker run`.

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
