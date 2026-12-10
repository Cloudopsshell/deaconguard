---
title: Dockerfiles, manifests and cloud templates
description: Check Dockerfiles, Kubernetes manifests, Terraform and CloudFormation in a pipeline, before anything is built or deployed, for risky settings such as root containers, public buckets and open firewalls.
---

`deaconguard config scan` checks the files that build and deploy containers and cloud resources, before anything is built or deployed: Dockerfiles (and Containerfiles), Kubernetes manifests and, from 1.40.0, [Terraform and CloudFormation](#terraform-and-cloudformation). It reads them as text, and builds, applies and runs nothing; it never contacts a cloud account. It needs DeaconGuard 1.4.0 or later.

```bash
deaconguard config scan .
deaconguard config scan Dockerfile deploy/ --fail-on high
helm template shop ./chart | deaconguard config scan - --fail-on high
kubectl kustomize deploy/production | deaconguard config scan -
deaconguard config scan infra/ --fail-on high
terraform show -json plan.out | deaconguard config scan -
```

A folder is searched for `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.dockerfile`, `*.yaml`, `*.yml`, `*.tf`, `*.tf.json`, `terraform.tfvars`, `*.auto.tfvars` and `*.json`; hidden folders (`.terraform` too), `node_modules` and `vendor` are left out. YAML and JSON files that aren't Kubernetes objects, CloudFormation templates or Terraform plans, such as CI workflows, Compose files or `package.json`, are skipped. `-` reads standard input.

**Helm charts** are templates, so render them first with `helm template`, with the values you deploy, and pipe the output in. A template file met in a folder is skipped, and the command says so.

## Output and failing the build

As for [images in pipelines](./ci-cd.md): `--fail-on critical|high|medium|low` exits with status **4** when a finding is at or above that severity, and `--format table|json|sarif|junit` with `--output FILE` writes a report. SARIF results point at the file and line, so GitHub code scanning shows them on the pull request's diff.

```text
Checked 3 files: 4 findings (1 critical, 2 high, 1 low)
  CRITICAL deploy/app.yaml:17 Deployment shop: container app is privileged [DG-K8S-001]
           A privileged container has every capability and the node's devices: it is root on the node. …
```

## Accepting a finding

Some findings are true and intended: a node agent needs the node's processes, for example. Accept them where they are, so the reason stays next to the file:

- **Kubernetes:** the annotation `deaconguard.io/ignore` on the object, or on its pod template, lists the rules to leave out:

  ```yaml
  metadata:
    annotations:
      deaconguard.io/ignore: "DG-K8S-002, DG-K8S-003"   # a node agent: reads the node's processes and files
  ```

- **Dockerfile:** a comment anywhere in it: `# deaconguard:ignore DG-DF-011`.
- **Terraform:** a comment inside the resource, or on the line above it: `# deaconguard:ignore DG-AWS-003`. In `.tf.json`, a `"//"` key in the resource with the same text.
- **CloudFormation:** a comment in the resource, or on the line above it, as for Terraform, or `deaconguard.io/ignore: "DG-AWS-005"` in the resource's `Metadata`, the only way in JSON templates.
- **Everywhere:** `--skip DG-DF-011,DG-K8S-013` leaves rules out of one run.

## Rules

`deaconguard config rules` lists them. The Kubernetes rules follow the Kubernetes [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) (baseline, then restricted) and the NSA/CISA Kubernetes Hardening Guidance (version 1.2); the Dockerfile rules, Docker's build best practices; the cloud rules, the mistakes that most often expose a cloud account. Each finding says how to fix it. Secret values are never shown, only their names.

### Dockerfiles

Only the last stage becomes the image, so the user and health check are checked there; every stage's base image is checked.

| Rule | Severity | Finding |
| --- | --- | --- |
| `DG-DF-001` | High | The image runs as root |
| `DG-DF-002` | Medium | The base image isn't pinned to a version |
| `DG-DF-003` | High | A secret is set in the image |
| `DG-DF-004` | Medium | A script is downloaded and run without being checked |
| `DG-DF-005` | Medium | ADD downloads a file from a URL |
| `DG-DF-006` | Low | ADD copies local files; COPY is clearer |
| `DG-DF-007` | Medium | The image uses sudo |
| `DG-DF-008` | Medium | The image exposes SSH |
| `DG-DF-009` | Medium | Files are made writable by everyone |
| `DG-DF-010` | Low | No .dockerignore: the build context may include secrets |
| `DG-DF-011` | Low | No HEALTHCHECK |

### Kubernetes

Pods and the workloads that run them (Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, ReplicationController, and Lists of them), and RBAC roles and bindings. A running cluster gets more checks, such as namespaces without network policies and the Kubernetes version: see [Kubernetes clusters](./kubernetes.md). A privileged container gets `DG-K8S-001` rather than the capability and privilege-escalation findings it implies. Rules that match a DISA Kubernetes STIG rule name it; see [Kubernetes clusters](./kubernetes.md#rules-for-clusters).

| Rule | Severity | Finding | Source | DISA STIG |
| --- | --- | --- | --- | --- |
| `DG-K8S-001` | Critical | A container is privileged | Pod Security Standards (baseline) |  |
| `DG-K8S-002` | High | The pod shares the node's network, process or IPC namespace | Pod Security Standards (baseline) |  |
| `DG-K8S-003` | High | The pod mounts a folder of the node (hostPath) | Pod Security Standards (baseline) |  |
| `DG-K8S-004` | High | A container adds a dangerous Linux capability | Pod Security Standards (baseline) |  |
| `DG-K8S-005` | Medium | A container uses a port on the node (hostPort) | Pod Security Standards (baseline) | V-242414 |
| `DG-K8S-006` | High | A container turns off seccomp, AppArmor or /proc masking | Pod Security Standards (baseline) |  |
| `DG-K8S-007` | Medium | A container may gain more privileges than its process has | Pod Security Standards (restricted) |  |
| `DG-K8S-008` | Medium | A container may run as root | Pod Security Standards (restricted) |  |
| `DG-K8S-009` | High | A container runs as root (runAsUser: 0) | Pod Security Standards (restricted) |  |
| `DG-K8S-010` | Low | A container keeps Linux capabilities it doesn't drop | Pod Security Standards (restricted) |  |
| `DG-K8S-011` | Low | No seccomp profile is set | Pod Security Standards (restricted) |  |
| `DG-K8S-012` | Low | A container's root file system is writable | NSA/CISA Hardening Guide |  |
| `DG-K8S-013` | Low | A container has no memory limit | NSA/CISA Hardening Guide |  |
| `DG-K8S-014` | Medium | A container image isn't pinned to a version | NSA/CISA Hardening Guide |  |
| `DG-K8S-015` | High | A secret is written into the manifest | NSA/CISA Hardening Guide | V-274883 |
| `DG-K8S-016` | Low | The pod gets a service account token it may not need | NSA/CISA Hardening Guide |  |
| `DG-K8S-020` | High | A binding grants cluster-admin | RBAC good practices |  |
| `DG-K8S-021` | High | A role grants every action on every resource | RBAC good practices |  |
| `DG-K8S-022` | Medium | A role can read secrets | RBAC good practices | V-274884 |
| `DG-K8S-023` | High | A role can escalate privileges | RBAC good practices |  |

## Terraform and CloudFormation

From 1.40.0, `config scan` checks AWS, Google Cloud and Azure resources in Terraform, and AWS resources in CloudFormation templates.

- **Terraform** is read a folder at a time, as Terraform reads a module: its `.tf` and `.tf.json` files, with each variable's `default`, then `terraform.tfvars` and `*.auto.tfvars`, and `locals`, filled in. A value only known when Terraform runs, such as a function's result or another resource's ID, is never reported. Modules from a registry aren't downloaded; a local module's folder is checked on its own.
- **A saved plan** has every value Terraform worked out, modules from a registry included. Save it as JSON and check that: `terraform plan -out plan.out`, then `terraform show -json plan.out > plan.json` and `deaconguard config scan plan.json`, or pipe it in as above. In a plan, a value only known after apply isn't reported, and null is the provider's default.
- **CloudFormation** templates, YAML or JSON, are found by their `AWSTemplateFormatVersion` or their `AWS::` resources. A `Ref` to a parameter with a `Default` is read as the default; other intrinsic functions (`!Sub`, `!GetAtt`, `Fn::If` ...) aren't known, so aren't reported.

```text
Checked 3 files: 3 findings (2 high, 1 medium)
  HIGH     infra/main.tf:56 aws_security_group.web: port 22 (SSH) open to 0.0.0.0/0 [DG-AWS-003]
  HIGH     infra/main.tf:90 aws_db_instance.orders: publicly_accessible = true [DG-AWS-008]
  MEDIUM   infra/main.tf:90 aws_db_instance.orders: storage_encrypted isn't true [DG-AWS-005]
```

The [GitHub Action](./ci-cd.md#github-actions) runs it with `scan: config`, and the GitLab template's config job too.

| Rule | Severity | Finding | Cloud |
| --- | --- | --- | --- |
| `DG-AWS-001` | High | An S3 bucket is open to everyone: a public ACL, or a bucket policy that allows everyone with no condition | AWS |
| `DG-AWS-002` | Medium | An S3 public access block is turned off | AWS |
| `DG-AWS-003` | High | A security group opens SSH, RDP or every port to the internet | AWS |
| `DG-AWS-004` | High | A security group opens a database port to the internet | AWS |
| `DG-AWS-005` | Medium | Stored data isn't encrypted: EBS volumes, RDS databases and clusters, EFS file systems, ElastiCache | AWS |
| `DG-AWS-006` | High | An IAM policy allows every action on every resource | AWS |
| `DG-AWS-007` | Medium | An IAM policy allows all of a service's actions (`s3:*`) on every resource | AWS |
| `DG-AWS-008` | High | A database is reachable from the internet (`publicly_accessible`) | AWS |
| `DG-AWS-009` | Medium | An instance or launch template allows the old metadata service (IMDSv1) | AWS |
| `DG-AWS-010` | Medium | An EKS cluster's API is open to the whole internet | AWS |
| `DG-AWS-011` | High | Anyone can assume an IAM role | AWS |
| `DG-GCP-001` | High | A firewall rule opens SSH, RDP, a database port or every port to the internet | Google Cloud |
| `DG-GCP-002` | High | A Cloud Storage bucket is open to everyone (`allUsers`, `allAuthenticatedUsers`) | Google Cloud |
| `DG-GCP-003` | High | A Cloud SQL instance accepts connections from the whole internet | Google Cloud |
| `DG-AZ-001` | High | A network security rule opens SSH, RDP, a database port or every port to the internet | Azure |
| `DG-AZ-002` | High | A storage container is open to everyone | Azure |
| `DG-AZ-003` | Medium | A storage account accepts plain HTTP or TLS older than 1.2 | Azure |
| `DG-CLOUD-001` | High | A password is written in the template, rather than read from a secret store | Any |

The database ports are those of MySQL, PostgreSQL, SQL Server, Oracle, Redis, MongoDB, Elasticsearch, Memcached, Cassandra and CouchDB.
