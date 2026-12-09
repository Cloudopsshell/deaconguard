---
title: Secrets in files
description: Find passwords, private keys and tokens left in container images, on servers and in project folders, shown masked.
---

From 1.37.0, DeaconGuard looks for **secrets left in files**: passwords, private keys and tokens for cloud and code services, where they shouldn't be. It looks in three places:

| Where | How | Needs |
| --- | --- | --- |
| **Container images** | Every [image scan](./images.md), in the dashboard and with `deaconguard image scan`, reads the text files in each layer | Server or CLI 1.37.0 |
| **Servers** | The **Secrets in files** check (`secrets`) reads configuration, scripts, web sites and shell history | Agent 1.37.0 |
| **Project folders** | `deaconguard secrets scan PATH...`, or `scan: secrets` in the [GitHub action](./ci-cd.md#github-actions) | CLI 1.37.0 |

**A secret never leaves the machine it was found on.** DeaconGuard reports the kind of secret, the file and line, and a few characters so you can tell which one it is, such as `ghp_…3zA5`. Passwords show only as `••••••••`. The full value isn't sent to the server, written to a report or shown in the dashboard.

## What it finds

| Rule | Severity | Finds |
| --- | --- | --- |
| `DG-SEC-001` | Critical (medium when protected by a passphrase) | Private keys: RSA, EC, DSA, OpenSSH, PGP and PKCS #8. A header alone, without a key under it, doesn't count |
| `DG-SEC-002` | Critical | AWS access key IDs |
| `DG-SEC-003` | Critical | AWS secret access keys, next to their name |
| `DG-SEC-004` | Critical | Google Cloud service account key files |
| `DG-SEC-005` | High | Google API keys |
| `DG-SEC-006` | Critical | Azure storage account keys in connection strings |
| `DG-SEC-007` | Critical | GitHub tokens (personal, OAuth, app and fine-grained) |
| `DG-SEC-008` | Critical | GitLab personal, deploy and runner tokens |
| `DG-SEC-009` | High | Slack tokens |
| `DG-SEC-010` | High | Slack webhooks |
| `DG-SEC-011` | Critical | Stripe live secret and restricted keys |
| `DG-SEC-012` | High | npm tokens |
| `DG-SEC-013` | High | PyPI tokens |
| `DG-SEC-014` | High | Docker Hub tokens |
| `DG-SEC-015` | High | SendGrid API keys |
| `DG-SEC-016` | High | OpenAI API keys |
| `DG-SEC-017` | High | Anthropic API keys |
| `DG-SEC-018` | High | Hugging Face tokens |
| `DG-SEC-019` | High | DigitalOcean tokens |
| `DG-SEC-020` | High | A password in a database, cache, queue, FTP, SMTP or LDAP URL, such as `postgres://shop:…@db/shop` |
| `DG-SEC-021` | Medium | A password, secret, key or token set in a `.env` file (not `.env.example` and the like) |

`deaconguard secrets rules` lists them. Each finding says what to do: remove the secret, from the history too, and revoke it and issue a new one at the service, because anyone who read the file can use it.

Values that show how to set a secret rather than being one aren't reported: ones with `example`, `changeme`, `your`, `xxxx`, `${…}`, `{{…}}` or `<…>` in them, and one character repeated. To leave out a value that's meant to be there, such as a test key, put **`deaconguard:ignore`** on its line, in a comment.

## What it reads

Text files up to 1 MB. Binary files (a zero byte near the start), images, fonts, archives, compiled files and certificates are skipped without reading.

These folders are skipped everywhere, because sample keys are common there and a project's own secrets aren't: `.git`, `node_modules`, `vendor`, `third_party`, `site-packages`, `dist-packages`, virtualenvs (`venv`, `.venv`, `.tox`), caches (`.cache`, `.npm`, `.cargo`, Go's `pkg/mod`) and test and example folders (`test`, `tests`, `testdata`, `testing`, `fixtures`, `example`, `examples`). In images and on servers, the folders the distribution and language runtimes own are skipped as well: `/usr/lib`, `/usr/share`, `/usr/include`, `/lib`, package databases and caches, `/var/log`, Python's and Node.js's own libraries in `/usr/local`, and the CA certificate folders.

### In images

Every layer is read, so **a secret is found even when a later layer deletes its file**: anyone who pulls the image can still read that layer. The finding says which layer, counted from 1, and whether a later layer deleted the file. On the official `postgres` image, for example, it finds the private key Debian's `ssl-cert` package generates at `/etc/ssl/private/ssl-cert-snakeoil.key`, the same in every container of that image. At most 512 MB of text is read per layer and 200 secrets are listed per image; a note says when a limit was reached. Layers read by an earlier release are read again once, so the first scan of an image after upgrading takes as long as a first scan.

`--skip-secrets` leaves secrets out of `image scan`'s report. In the dashboard, an image's result has a **Secrets in the image's files** section.

### On servers

The check reads `/etc`, `/root`, `/home`, `/opt`, `/srv`, `/var/www`, `/usr/local/bin`, `/usr/local/sbin`, `/usr/local/etc` and `/app`, each on its own file system, without following links. It leaves out the places keys belong: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `/etc/ssh`, `/etc/ssl/private`, `/etc/pki/tls/private`, `/etc/kubernetes/pki`, `/etc/rancher`, `/etc/letsencrypt`, `/etc/wireguard` and container storage. Who can read those is the [attack path check](./attack-paths.md)'s job.

A finding in a file every account on the machine can read says so. The check reads at most 50,000 files and 256 MB, for at most 3 minutes, and runs only on the machine the agent is installed on. It isn't ticked by default in the scan dialog; choose **Secrets in files**, or:

```bash
deaconguard scan HOST_ID --checks secrets
```

New secrets on a host send the **Attack paths and secrets** [notification](./notifications.md).

### In project folders

```bash
deaconguard secrets scan . --fail-on high
```

It walks the folders given, without following links, and takes the same options as [`config scan`](./config-checks.md): `--fail-on`, `--skip DG-SEC-021`, `--format table|json|sarif|junit`, `--output` and `--summary`. It exits with status 4 when a secret is at or above `--fail-on`. In the GitHub action:

```yaml
      - uses: Cloudopsshell/deaconguard@v@RELEASE@
        with:
          scan: secrets
          target: .
          fail-on: high
```

## What it doesn't do

- It doesn't check whether a secret still works: it never contacts the service.
- It finds secrets by their published format and by names such as `aws_secret_access_key`. A password in an ordinary variable outside a `.env` file, or a token in a format it doesn't know, isn't found.
- It reads the files as they are now. In a project folder, a secret removed from the files but still in the git history isn't found; in an image, every layer is read.
