---
title: Quantum readiness
description: Check that SSH and TLS offer a post-quantum key exchange, and list the keys and certificates to replace later.
---

A large enough quantum computer would break RSA, elliptic curves and Diffie-Hellman. None exists yet, but traffic recorded today could be decrypted once one does ("harvest now, decrypt later"). The fix that is ready now is a **hybrid key exchange**: it mixes a post-quantum method (ML-KEM, or Streamlined NTRU Prime in OpenSSH) with X25519, so a connection is at least as strong as before. OpenSSH, OpenSSL 3.5, Go, Chrome, Firefox and the big CDNs already offer it.

DeaconGuard checks it in three places (1.38.0 and later), gives each machine and cluster a readiness score, can stop a CI build that isn't ready, and exports what it found as a cryptography bill of materials (1.39.0 and later).

## On servers

The **Quantum readiness** check (`quantum`) asks the machine:

- **The SSH server's key exchange methods**, with `sshd -T` as root, or from `sshd_config` and OpenSSH's own defaults without it. It reports a server that offers none of `mlkem768x25519-sha256`, `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com`, and says how to turn one on for its OpenSSH version.
- **The OpenSSL version**, from `openssl version` or `ssh -V`. OpenSSL before 3.5 has no ML-KEM, so the web servers, mail servers and databases that use it can't offer `X25519MLKEM768`.
- **An inventory**, for planning: the SSH host keys and the certificates in the usual server folders (`/etc/letsencrypt/live`, `/etc/nginx`, `/etc/apache2`, `/etc/httpd`, `/etc/haproxy`, `/etc/ssl/private`, `/etc/pki/tls`, `/etc/postfix`, `/etc/dovecot`, `/etc/kubernetes/pki`, k3s's TLS folder), with each key's type and size. RSA, ECDSA and Ed25519 would all fall to a quantum computer, but no public certificate authority issues post-quantum certificates yet, so they aren't findings: the list says what to replace later. Only the certificate blocks of those files are read, never a private key that shares a file with them.

It isn't ticked by default: choose it in the scan dialog or a schedule, or add `quantum` to `--checks`. It takes about a second. The host's **Quantum readiness** tab shows a **Cryptography on this machine** table above the findings, with the machine's score and a **CBOM** download.

| Rule | Severity | Finding |
| --- | --- | --- |
| `quantum.ssh-kex` | Medium | The SSH server offers no post-quantum key exchange |
| `quantum.openssl` | Low | OpenSSL has no post-quantum key exchange (before 3.5) |

### Turning it on

- **OpenSSH 9.9 and later** (Debian 13, Ubuntu 25.04 and later) offer `mlkem768x25519-sha256` by default. If the check reports it, a `KexAlgorithms` line in `/etc/ssh/sshd_config` or `/etc/ssh/sshd_config.d/` replaced the defaults: remove it, or put `mlkem768x25519-sha256` first in it, then `sudo systemctl reload ssh` (`sshd` on RHEL-family systems).
- **OpenSSH 9.0 to 9.8** (Ubuntu 24.04, Debian 12) offer `sntrup761x25519-sha512@openssh.com` by default; the same applies.
- **OpenSSH 8.5 to 8.9** (Ubuntu 22.04) have it but don't offer it by default: add `KexAlgorithms ^sntrup761x25519-sha512@openssh.com` to `sshd_config`.
- **Older OpenSSH** has none: upgrade the operating system.
- **OpenSSL before 3.5**: Debian 13, Ubuntu 26.04 and Alpine 3.22 ship 3.5 or later. Until a machine has it, terminate TLS on a proxy, load balancer or CDN that offers `X25519MLKEM768`.

## The readiness score

From 1.39.0, each machine checked gets a score: of the key exchanges it offers, its SSH server and its OpenSSL, how many are post-quantum. A machine without an SSH server is scored on OpenSSL alone, and an SSH server whose methods couldn't be read is left out rather than guessed.

| Badge | Means |
| --- | --- |
| **Quantum-ready** | Every key exchange it offers is post-quantum |
| **Partly quantum-ready** | Some are, such as SSH with ML-KEM but OpenSSL 3.0 |
| **Not quantum-ready** | None is |

The badge shows on the host's **Quantum readiness** tab, beside the operating system on the **Hosts** page (only when a machine isn't ready), and on a cluster's page, where a **Quantum readiness** line adds up its nodes: how many are fully ready, the key exchanges across all of them, and the keys and certificates to replace later. Each node in the **Nodes** tab has its own badge. The score is worked out when a scan is saved, so scans saved by earlier releases show it on the host's tab but not in the lists until the check runs again.

## Cryptography bill of materials (CBOM)

A CBOM lists the cryptography a machine uses, as an SBOM lists its software. From 1.39.0, every scan with the Quantum readiness check can be downloaded as one, in CycloneDX 1.6, with the **CBOM (CycloneDX)** button on the host's tab or the scan report, or with `deaconguard sbom SCAN_ID --format cbom` on the server. It holds:

- **OpenSSL and OpenSSH**, with their versions, and whether OpenSSL has ML-KEM.
- **The SSH server** as a protocol, pointing at each key exchange method it offers.
- **Each SSH host key and certificate**, with its file, its key type, and for certificates the subject, the signature algorithm and the expiry date.
- **Each algorithm once**, with `nistQuantumSecurityLevel`: 0 for those a quantum computer would break (RSA, ECDSA, Ed25519, X25519, Diffie-Hellman), 3 for ML-KEM-768. It is left out where the category isn't settled, as for sntrup761.

Feed it to a tool that tracks cryptography across a company, or keep it to show auditors what will need replacing.

## Stop a build that isn't ready

From 1.39.0, `--fail-on-quantum` exits with status 4 when something has no post-quantum key exchange, whatever `--fail-on` says:

- `deaconguard image scan IMAGE --fail-on-quantum`: when the image's OpenSSL has no ML-KEM, or its OpenSSH has no post-quantum method. An image with neither has nothing to fail on.
- `deaconguard tls check HOST... --fail-on-quantum`: when a service doesn't accept `X25519MLKEM768`.
- `deaconguard net scan TARGET... --tls --fail-on-quantum`: when a TLS service or an SSH server has none.

In the GitHub Action, set `fail-on-quantum: "true"` on an image scan:

```yaml
- uses: Cloudopsshell/deaconguard@v@RELEASE@
  with:
    target: ghcr.io/acme/shop:4.2
    fail-on: critical
    fail-on-quantum: "true"
```

The run's Summary page says why it failed: `Post-quantum: OpenSSL 3.0.13 has no ML-KEM (3.5 adds it) — failed --fail-on-quantum`.

## From the network

`deaconguard tls check` and `deaconguard net scan --tls` say whether each TLS service accepts `X25519MLKEM768`, with a TLS 1.3 handshake that offers only that, and show the key exchange and the certificate's key:

```text
shop.example.com:443: TLS 1.3, TLS_AES_128_GCM_SHA256, key exchange X25519MLKEM768 (post-quantum); certificate RSA 2048 for shop.example.com, ...
```

`net scan --tls` also reads each SSH server's key exchange methods. It sends only its own greeting and reads the server's first message, the list of methods; it never starts a key exchange or tries to log in. The dashboard's **Network** page does the same for targets with TLS checks on.

| Rule | Severity | Finding |
| --- | --- | --- |
| `DG-TLS-012` | Low | No post-quantum key exchange (X25519MLKEM768) |
| `DG-SSH-001` | Medium | The SSH server offers no post-quantum key exchange |

## In images

`deaconguard image scan` says which OpenSSL and OpenSSH an image's packages hold and whether they can do it, on a **Post-quantum** line, in the JSON report (`post_quantum`) and in the CI run summary:

```text
Post-quantum: OpenSSL 3.0.13 has no ML-KEM (3.5 adds it)
```
