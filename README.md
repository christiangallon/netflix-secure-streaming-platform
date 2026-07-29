# Netflix-Inspired Secure Streaming & Traffic Defense Platform

[![Terraform](https://img.shields.io/badge/Terraform-1.9%2B-7B42BC?logo=terraform&logoColor=white)](https://developer.hashicorp.com/terraform)
[![AWS](https://img.shields.io/badge/AWS-VPC%20%7C%20EKS%20%7C%20Aurora%20%7C%20GuardDuty-232F3E?logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![EKS](https://img.shields.io/badge/Kubernetes-EKS%201.29-326CE5?logo=kubernetes&logoColor=white)](https://aws.amazon.com/eks/)
[![Ansible](https://img.shields.io/badge/Ansible-Core%202.16-EE0000?logo=ansible&logoColor=white)](https://docs.ansible.com/)
[![Security](https://img.shields.io/badge/Model-Zero%20Trust%20Networking-006400)](#security-controls-matrix)

> A production-shaped streaming backend for a media platform, built around **zero-trust AWS
> networking**, **traffic surge protection**, and **automated threat detection and containment**
> for a globally distributed audience.

**Domain:** Media Streaming • Cloud Security & Network Engineering
**Primary signal:** Zero Trust Networking + Resilience + Distributed Systems

---

## Table of contents

1. [Business context and problem statement](#business-context-and-problem-statement)
2. [Architecture overview](#architecture-overview)
3. [Business impact](#business-impact)
4. [Technology stack](#technology-stack)
5. [Security controls matrix](#security-controls-matrix)
6. [Module breakdown](#module-breakdown)
7. [Deployment](#deployment)
8. [Operating the platform](#operating-the-platform)
9. [Design decisions and trade-offs](#design-decisions-and-trade-offs)
10. [Portfolio signal](#portfolio-signal)

---

## Business context and problem statement

A subscription streaming service earns revenue on two promises: *the stream plays* and *the
content stays inside the paywall*. Both promises fail in the same 30-minute window — the
premiere of a tentpole title, a live sports final, a regional launch — because that is exactly
when three pressures arrive at once:

| Pressure | What actually happens | Business consequence |
| --- | --- | --- |
| **Legitimate demand surge** | Concurrent viewers jump 5–20× in minutes. Manifest requests spike before segment requests, so the platform is already saturated by the time bandwidth graphs move. | Buffering and playback failures during the single most-watched event of the quarter; churn and refunds. |
| **Abusive traffic riding the surge** | Credential stuffing, manifest scraping, and segment-ripping bots hide inside the noise. Naive autoscaling *helps* the attacker by paying for their traffic. | Content leakage, inflated egress and compute cost, and a scaling event that never converges. |
| **Operator error under pressure** | Someone widens a security group, attaches a broad IAM policy, or opens an origin to the internet to "get the stream back up". | A permanent hole punched in the perimeter during an incident, discovered months later. |

Most streaming reference architectures optimise only for throughput. This project treats
**security posture, surge behaviour, and blast radius as one coupled system**:

* The network is **zero trust by construction** — three subnet tiers, an isolated data tier with
  no route to the internet at all, no SSH anywhere, and default-deny NACLs and Kubernetes
  NetworkPolicies rather than allow-all with exceptions.
* Traffic defence **distinguishes a surge from an attack before it scales**. A Python
  classifier reads CloudWatch signals every five minutes and decides between "add capacity",
  "tighten WAF", and "isolate" — because those three responses are not interchangeable.
* Detection is **wired to a bounded response**. GuardDuty findings and log-derived metrics
  flow into Lambda responders that can insert NACL denies, tighten rate limits, and quarantine a
  compromised instance — every one of them idempotent, scoped, and shipped with `DRY_RUN`
  enabled by default.

---

## Architecture overview

### Network topology — `10.40.0.0/16`, three tiers × three Availability Zones

```
                              Internet
                                 │
                     ┌───────────┴────────────┐
                     │   AWS WAFv2 web ACL    │  10 rules: IP blocklist, geo-block,
                     │  (regional, on ALB)    │  per-IP rate limit, manifest-specific
                     └───────────┬────────────┘  rate limit, 5 AWS managed rule groups
                                 │
╔════════════════════════════════╪═══════════════════════════════════════════════════╗
║  VPC  netflix-stream-prod  10.40.0.0/16          flow logs ─► S3 + CloudWatch Logs  ║
║                                │                                                   ║
║  ┌─────────────────────────────┴──────────────────────────────────────────────┐    ║
║  │ PUBLIC TIER      nacl: public       IGW route                              │    ║
║  │ 10.40.0.0/20      10.40.16.0/20      10.40.32.0/20      (az a / b / c)     │    ║
║  │   • Application Load Balancer  :443 / :80→redirect                         │    ║
║  │   • NAT Gateway per AZ (no cross-AZ dependency during an AZ event)         │    ║
║  └─────────────────────────────┬──────────────────────────────────────────────┘    ║
║                                │ HTTPS :8443 (re-encrypted to origin)              ║
║  ┌─────────────────────────────┴──────────────────────────────────────────────┐    ║
║  │ PRIVATE TIER     nacl: private (rules 1-99 reserved for auto-block)        │    ║
║  │ 10.40.48.0/20     10.40.64.0/20      10.40.80.0/20      (az a / b / c)     │    ║
║  │   • EC2 origin Auto Scaling group — nginx, IMDSv2-only, SSM-managed        │    ║
║  │   • EKS 1.29 managed node group — streaming API / packager pods            │    ║
║  │   • guardduty-processor Lambda (VPC-attached, uses VPC endpoints)          │    ║
║  │   • egress only via NAT; no inbound path from the internet                 │    ║
║  └─────────────────────────────┬──────────────────────────────────────────────┘    ║
║                                │ PostgreSQL :5432 (TLS enforced, force_ssl=1)      ║
║  ┌─────────────────────────────┴──────────────────────────────────────────────┐    ║
║  │ ISOLATED TIER    nacl: isolated     ** no route to IGW or NAT **           │    ║
║  │ 10.40.96.0/20    10.40.112.0/20     10.40.128.0/20      (az a / b / c)     │    ║
║  │   • Aurora PostgreSQL 15.4 cluster: 1 writer + 2 readers                   │    ║
║  │   • KMS-encrypted storage, credentials in Secrets Manager (rotatable)      │    ║
║  └────────────────────────────────────────────────────────────────────────────┘    ║
║                                                                                    ║
║  quarantine SG — zero ingress, zero egress. Pre-created so containment is a         ║
║  single API call and never requires authoring policy during an incident.            ║
╚════════════════════════════════════════════════════════════════════════════════════╝
        │                    │                    │                    │
   S3 content            S3 logs            GuardDuty            CloudWatch
   (SSE-KMS,          (AES256, access     (detector + S3 /       (3 metric filters,
   versioned,          logs, flow logs,    EKS / Malware         12 alarms, 1 composite
   TLS-only policy)    WAF logs)           protection)           alarm, 11-widget board)
```

### Detection and response path

```
 ┌──────────────┐   finding    ┌───────────────┐   EventBridge   ┌──────────────────────┐
 │  GuardDuty   ├─────────────►│  EventBridge  ├────────────────►│ guardduty-processor  │
 └──────────────┘  sev ≥ 4.0   │     rule      │                 │       (Lambda)       │
                               └───────────────┘                 └──────────┬───────────┘
                                                                            │
   NACL DENY in reserved window 1-99 ◄──────────────────────────────────────┤
   WAF IP-set entry ◄─────────────────────────────────────────────────────── │
   SNS + Slack notification ◄────────────────────────────────────────────────┘

 ┌──────────────┐  every 5 min ┌──────────────────────┐   SURGE  ► emergency scale-out
 │  CloudWatch  ├─────────────►│   traffic-monitor    ├── ABUSE  ► notify, do NOT scale
 │   metrics    │              │      (Lambda)        ├── DEGRADED ► page on-call
 └──────────────┘              └──────────────────────┘   HEALTHY ► publish metrics only

 ┌──────────────┐   hourly     ┌──────────────────────┐
 │ S3 access    ├─────────────►│ content-access-      ├──► 6 detectors: VOLUME, REQUEST_RATE,
 │    logs      │              │ auditor (Lambda)     │    ENUMERATION, AFTER_HOURS,
 └──────────────┘              └──────────────────────┘    ACCESS_DENIED_SPIKE, WEAK_TLS

 ┌──────────────┐  one-click   ┌──────────────────────┐
 │  on-call /   ├─────────────►│   threat-response    ├──► isolate → tag → forensic snapshots
 │  runbook 1.1 │  (DRY_RUN    │      (Lambda)        │    → revoke IAM sessions → SNS report
 └──────────────┘   by default)└──────────────────────┘
```

> **Why the containment Lambda is deliberately *not* auto-triggered:** ripping an instance out of
> service on a single GuardDuty finding is a self-inflicted outage waiting to happen. The
> responder is invoked from the runbook (one click, auditable) unless
> `enable_automated_containment = true` is set explicitly. `DRY_RUN` defaults to `true` so the
> first invocation in any account prints the plan instead of executing it.

---

## Business impact

**1. Protects premium content and subscriber trust during high-demand events.**
Manifest and segment endpoints get their own WAF rate limits, the origin fleet has a dedicated
emergency scale-out policy, and the S3 content-access auditor detects enumeration and
segment-ripping patterns that ordinary 4xx dashboards miss. The paywall holds and the stream
plays during the events that decide the quarter.

**2. Reduces blast radius from abuse or misconfiguration through automated monitoring.**
Every tier is default-deny; the data tier has no internet route to misconfigure. Log-derived
metric filters and 12 CloudWatch alarms turn privilege-escalation attempts, flow-log reject
surges, and forbidden-segment spikes into pages within minutes, and the pre-built quarantine
security group plus scoped forensic IAM role make containment a bounded, reviewable action
instead of an improvised one.

**3. Aligns cloud networking and resilience to secure platform engineering.**
The same Terraform describes the network perimeter, the workload, the detection controls, and the
alarms — so posture and capacity are reviewed together in one pull request. Ansible enforces host
hardening idempotently, Kubernetes NetworkPolicies mirror the VPC's tiering inside the cluster,
and every alarm points at a numbered runbook section so the response is as engineered as the
infrastructure.

---

## Technology stack

| Layer | Technology | Role in this platform |
| --- | --- | --- |
| Infrastructure as code | **Terraform 1.9+**, AWS provider ~> 5.60 | Single source of truth for network, workload, detection and alarms. Providers pinned by hash in `.terraform.lock.hcl`. |
| Networking | **Amazon VPC**, subnets, route tables, **NACLs**, NAT GW, VPC endpoints | Three-tier zero-trust topology across 3 AZs; isolated data tier with no egress route. |
| Perimeter | **AWS WAFv2**, **Application Load Balancer** | 10-rule web ACL: IP blocklist, geo-block, per-IP and manifest-specific rate limits, 5 AWS managed rule groups. TLS terminated and re-encrypted to origin. |
| Access control | **Security Groups** (incl. `quarantine`) | Referenced-SG rules only — no CIDR allow-lists between tiers, no SSH ingress anywhere. |
| Compute (VM) | **Amazon EC2** + Auto Scaling group, launch template | nginx origin fleet, IMDSv2 required, encrypted EBS, instance refresh on template change. |
| Compute (containers) | **Amazon EKS 1.29** + managed node group | Streaming API / packager workloads; private-only API endpoint, envelope encryption for secrets. |
| Orchestration policy | **Kubernetes** manifests | Pod Security Admission `restricted`, 5 NetworkPolicies, HPA 3→40 replicas, PodDisruptionBudget. |
| Data | **Amazon Aurora PostgreSQL 15.4** | Writer + 2 readers in the isolated tier; `rds.force_ssl=1`, KMS at rest, Secrets Manager credentials. |
| Object storage | **Amazon S3** | Content bucket (SSE-KMS, versioned, TLS-only bucket policy) and logs bucket (server access logs, flow logs, WAF logs). |
| Identity | **AWS IAM** | Least-privilege instance/Lambda roles, IRSA for pods, break-glass `incident_responder` role. |
| Threat detection | **Amazon GuardDuty** | Detector with S3, EKS audit-log, EKS runtime and malware protection; suppression filter for known-benign noise. |
| Observability | **CloudWatch** Logs/Metrics/Alarms/Dashboard, **EventBridge**, **SNS**, **SQS** DLQ | 3 log metric filters, 12 alarms, 1 composite `platform_under_attack` alarm, 11-widget dashboard. |
| Configuration management | **Ansible** (`aws_ec2` dynamic inventory, `aws_ssm` connection) | Zero-SSH host configuration: streaming role, CIS-flavoured hardening role, monitoring-agent play. |
| Automation | **Python 3.12** (boto3, stdlib only) | Four responders: GuardDuty processor, traffic classifier, threat containment, content-access auditor. |

---

## Security controls matrix

| # | Control | Implementation | Where | Failure mode it prevents |
| --- | --- | --- | --- | --- |
| 1 | Managed threat detection | GuardDuty detector, 15-min publishing, S3 + EKS audit + EKS runtime + malware protection, suppression filter | `terraform/guardduty.tf` | Compromised instance / crypto-mining / credential exfiltration going unnoticed. |
| 2 | Automated finding triage | EventBridge rule → `guardduty-processor` Lambda → NACL deny + WAF IP set + SNS/Slack | `terraform/guardduty.tf`, `python/guardduty_processor.py` | Findings sitting in a console nobody watches at 03:00. |
| 3 | Web application firewall | WAFv2 web ACL: IP blocklist, geo-block, 2 rate-based rules, AWS Common / KnownBadInputs / IpReputation / SQLi / Linux rule groups, anonymous-IP counter | `terraform/waf.tf` | L7 flood, scraping, injection, and TOR/proxy abuse reaching the origin. |
| 4 | Network ACLs (subnet-level, stateless) | 3 NACLs; **private NACL reserves rule numbers 1–99** exclusively for automated denies | `terraform/vpc.tf` | Automation and humans fighting over rule numbers mid-incident; no coarse choke point above SGs. |
| 5 | Security groups (instance-level, stateful) | ALB→origin, origin→Aurora, EKS control-plane↔nodes by SG reference; **`quarantine` SG with zero rules**; **no port 22 rule exists anywhere** | `terraform/security_groups.tf` | Lateral movement, and containment requiring new policy authoring under pressure. |
| 6 | Isolated data tier | Aurora subnets have route tables with **no IGW and no NAT route** | `terraform/vpc.tf`, `terraform/aurora.tf` | A database exfiltration path existing at all, even if an SG is widened. |
| 7 | No interactive SSH | SSM Session Manager only; Ansible connects with `aws_ssm`; hardening role **disables `sshd`** and blacklists it | `ansible/roles/security/tasks/main.yml` | Key sprawl, bastion hosts, and unlogged shell access. |
| 8 | IAM least privilege | Per-workload roles, resource ARNs and condition keys instead of `*`, IRSA for pods, scoped break-glass `incident_responder` | `terraform/iam.tf` | Over-broad roles becoming the actual blast radius after any compromise. |
| 9 | Encryption at rest | Customer-managed KMS key with rotation for S3 content, EBS, Aurora, EKS secrets, CloudWatch Logs; logs bucket AES256 (log-delivery principals cannot use a CMK) | `terraform/s3.tf`, `aurora.tf`, `eks.tf`, `ec2.tf` | Snapshot/backup/object disclosure. |
| 10 | Encryption in transit | ALB HTTPS with TLS 1.3 policy, HTTPS re-encryption to origin `:8443`, `rds.force_ssl=1`, S3 `aws:SecureTransport` deny | `terraform/ec2.tf`, `aurora.tf`, `s3.tf` | Plaintext manifests/segments/queries inside the VPC. |
| 11 | Instance metadata protection | `http_tokens = required` (IMDSv2), hop limit 1; Kubernetes NetworkPolicy denies egress to `169.254.169.254` | `terraform/ec2.tf`, `kubernetes/network-policy.yaml` | SSRF-to-credentials, the classic streaming-edge breach path. |
| 12 | Pod-level zero trust | PSA `restricted`, non-root, read-only root FS, dropped capabilities, 5 default-deny NetworkPolicies | `kubernetes/*.yaml` | A single compromised pod reaching the data tier or the metadata service. |
| 13 | Audit and flow visibility | VPC flow logs → S3 + CloudWatch, S3 server access logs, ALB access logs, WAF logs, EKS control-plane logs, `auditd` with an immutable ruleset (`-e 2`) | `terraform/vpc.tf`, `s3.tf`, `waf.tf`, `ansible/roles/security` | Post-incident investigation with no evidence. |
| 14 | Log-derived detection | Metric filters for forbidden-segment surges, privilege-escalation attempts, and flow-log rejects | `terraform/cloudwatch.tf` | Attacks that never trip a managed rule. |
| 15 | Surge-vs-abuse discrimination | `traffic_monitor.py` classifier: SURGE scales out, **ABUSE explicitly does not** | `python/traffic_monitor.py` | Autoscaling into an attacker's bill. |
| 16 | Bounded containment | `threat_response.py`: quarantine SG swap → tags → `CreateSnapshots` → session revocation, idempotent, `DRY_RUN=true` default, `--execute` to commit | `python/threat_response.py` | Automation causing a bigger outage than the threat. |
| 17 | Content-access analytics | `content_access_auditor.py`: 6 behavioural detectors over S3 access logs, per (requester, source IP) | `python/content_access_auditor.py` | Slow, quiet content harvesting under the 4xx noise floor. |
| 18 | Supply-chain / drift control | Committed `.terraform.lock.hcl`, pinned boto3 ranges, `nginx -t` and `sshd -t` validation before any config is applied | repo-wide | Silent provider drift; a bad template bricking the fleet. |

---

## Module breakdown

### `terraform/` — infrastructure and detection controls

| File | Contents |
| --- | --- |
| `providers.tf` | AWS provider ~> 5.60, default tags, commented S3 + DynamoDB remote-state backend. |
| `main.tf` | `locals` (name prefix, AZ/CIDR maths, tag map), caller identity and AZ data sources. |
| `variables.tf` | 30 typed variables with validation blocks (CIDR shape, AZ count 2–3, thresholds, `enable_automated_containment`). |
| `outputs.tf` | Network/workload/data/security outputs, `kubeconfig_command`, `ansible_dynamic_inventory_filter`, and a `verification_commands` map of copy-paste posture checks. |
| `vpc.tf` | VPC, 9 subnets, IGW, per-AZ NAT, 3 route-table sets, 3 NACLs (private reserving 1–99), flow logs to S3 + CloudWatch, gateway/interface VPC endpoints. |
| `security_groups.tf` | ALB, origin, EKS cluster/node, Aurora, Lambda, VPC-endpoint and `quarantine` groups — SG-reference rules only, zero SSH. |
| `iam.tf` | Origin instance role (SSM + scoped S3 + metrics), Lambda execution roles, EKS cluster/node roles, OIDC provider + IRSA role, `incident_responder` break-glass role with forensic-snapshot and emergency-scaling permissions. |
| `s3.tf` | Content bucket (SSE-KMS, versioning, lifecycle, TLS-only policy, public access block) and logs bucket (AES256, log-delivery policies, retention lifecycle). |
| `ec2.tf` | Launch template (IMDSv2, encrypted EBS, `templates/streaming_bootstrap.sh.tftpl`), ASG with instance refresh, ALB + HTTPS listener + target group, 3 scaling policies including `emergency_scale_out`. |
| `eks.tf` | EKS 1.29 cluster (private endpoint, secrets envelope encryption, all control-plane log types), managed node group, core addons, access entries. |
| `aurora.tf` | Aurora PostgreSQL 15.4 cluster in the isolated tier, writer + `aurora_reader_count` readers, parameter groups with `force_ssl`, Secrets Manager master secret, enhanced monitoring, Performance Insights. |
| `guardduty.tf` | Detector + protection features + suppression filter, EventBridge rule, SNS topic + e-mail subscriptions, SQS DLQ, and the four Lambda functions with their log groups. |
| `waf.tf` | Regional web ACL with 10 rules, managed IP blocklist set, internal allow-list set, WAF logging to `aws-waf-logs-*`. |
| `cloudwatch.tf` | 3 log metric filters, 12 metric alarms, the `platform_under_attack` composite alarm, and an 11-widget operations dashboard. Every alarm description cites a runbook section. |
| `terraform.tfvars.example` | Documented, safe-to-copy variable values. |

### `kubernetes/` — in-cluster zero trust

| File | Contents |
| --- | --- |
| `namespace.yaml` | `streaming` namespace with Pod Security Admission `restricted`, IRSA-annotated service account, ResourceQuota, LimitRange. |
| `streaming-deployment.yaml` | Origin deployment (nginx `:8080` app, `:9090` metrics), non-root, read-only root FS, probes, topology spread, plus two ConfigMaps. |
| `streaming-service.yaml` | ClusterIP service, headless metrics service, and an ALB Ingress annotated to attach the WAF web ACL. |
| `hpa.yaml` | HorizontalPodAutoscaler 3→40 replicas with asymmetric scale-up/scale-down behaviour (fast up, slow down). |
| `network-policy.yaml` | 5 policies: default-deny ingress+egress, ALB ingress, DNS egress, data-tier egress by CIDR, and an explicit IMDS deny. |
| `pod-disruption-budget.yaml` | `minAvailable: 67%` so node rotation can never collapse playback capacity. |

### `ansible/` — host configuration without SSH

| File | Contents |
| --- | --- |
| `ansible.cfg` | `aws_ec2` inventory plugin, `profile_tasks` callback, JSON fact caching, no host-key prompts. |
| `inventory/hosts.yml` | Dynamic inventory filtered on `tag:Project` + `tag:ManagedBy=terraform` + `running`, with `role_/env_/az_/type_` keyed groups. |
| `inventory/group_vars/all.yml` | Shared identity, subnet CIDRs, ports, CloudWatch namespace/log group, SSM bucket and target-group ARN from the environment. |
| `playbooks/streaming_server.yml` | Rolling deploy at `serial: 25%`, `max_fail_percentage: 0`, ALB deregister → configure → re-register → wait for `healthy`. |
| `playbooks/security_hardening.yml` | Posture capture before/after, hardening role at `serial: 33%`, post-run health check, `HardeningRunCompleted` metric. |
| `playbooks/monitoring_agent.yml` | CloudWatch agent config (metrics + 4 log streams) and node_exporter 1.8.2 under a hardened systemd unit. |
| `roles/streaming/` | Packages, service account, self-signed origin TLS + `ffdhe2048` group, `nginx.conf.j2` applied with `validate: nginx -t -c %s`, logrotate, handlers, and HTTP verification. |
| `roles/security/` | Legacy-package removal, `sshd_config.j2` (validated, then `sshd` disabled outright), ~30 sysctl controls, module blacklist, `limits.d`, `auditd` tuning with an immutable ruleset, umask/cron/banner controls, evidence collection with `assert` gates. |

### `python/` — detection and response automation

| File | Contents |
| --- | --- |
| `guardduty_processor.py` | Normalises EventBridge *and* SNS envelopes, extracts the remote IP from `service.action`, decides `is_blockable` (skips private/RFC-5737/internal space), inserts a NACL DENY in the reserved 1–99 window with LRU eviction and race handling, notifies SNS + Slack via `urllib`. |
| `traffic_monitor.py` | One `get_metric_data` call with 9 queries; classifies SURGE / ABUSE / DEGRADED / HEALTHY; triggers `emergency_scale_out` only for SURGE; publishes derived custom metrics. |
| `threat_response.py` | Idempotent containment: replace instance SGs with `quarantine` → tag → `CreateSnapshots` forensic set → revoke IAM sessions via an `AWSRevokeOlderSessions` deny policy keyed on `aws:TokenIssueTime` → SNS report. `DRY_RUN=true` default; CLI needs `--execute`. |
| `content_access_auditor.py` | Regex tokeniser for S3 server access logs, per-(requester, IP) actor profiles, 6 detectors (VOLUME, REQUEST_RATE, ENUMERATION, AFTER_HOURS, ACCESS_DENIED_SPIKE, WEAK_TLS), 2 000-object scan ceiling reported as `coverage.truncated`. |
| `requirements.txt` | Pinned boto3/botocore ranges and the rationale for the zero-extra-dependency design. |

Every module is **runnable offline**: each has a `__main__` self-test with synthetic data, and all
AWS clients are wrapped in a `_LazyClient` proxy so importing the module never requires a region
or credentials.

```bash
python3 python/guardduty_processor.py       # envelope parsing + is_blockable table
python3 python/traffic_monitor.py           # 4 classification scenarios
python3 python/content_access_auditor.py    # parses 301 synthetic log lines, 5 detectors fire
python3 python/threat_response.py --help    # containment CLI (requires --execute to act)
```

### `docs/`

| File | Contents |
| --- | --- |
| `architecture.md` | Topology, request path, detection pipeline, data flows, failure-domain analysis, scaling model. |
| `runbook.md` | Numbered response procedures (1.1 – 5.1) matching every CloudWatch alarm description, plus DR and scaling procedures. |

---

## Deployment

### Prerequisites

| Tool | Version | Notes |
| --- | --- | --- |
| Terraform | ≥ 1.9.0 | Provider hashes pinned in `.terraform.lock.hcl`. |
| AWS CLI | ≥ 2.15 | Credentials with permission to create VPC/EKS/RDS/IAM resources. |
| kubectl | ≥ 1.29 | Must match the EKS minor version within one release. |
| Ansible | core ≥ 2.16 | Plus `amazon.aws` collection and the `boto3`/`botocore` Python libraries. |
| Python | 3.12 | For the Lambda sources and local self-tests. |
| Session Manager plugin | latest | Required by the `aws_ssm` Ansible connection. |

```bash
ansible-galaxy collection install amazon.aws community.general
pip install -r python/requirements.txt
```

### 1. Provision the platform

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit: aws_region, security_alert_emails, trusted_admin_cidrs, blocked_country_codes.

terraform init
terraform validate
terraform plan  -out=tfplan          # review the plan; it is not a formality here
terraform apply tfplan
```

`terraform apply` creates the VPC and its three tiers, the ALB + WAF, the origin ASG, the EKS
cluster, the Aurora cluster, GuardDuty, all four Lambdas, and the full alarm/dashboard set.
Expect roughly 20–25 minutes, dominated by EKS and Aurora.

> **Enable the S3 remote-state backend before any team use.** It is commented out in
> `providers.tf` so the repo can be cloned and planned without pre-existing infrastructure —
> local state is fine for a demo and unacceptable for shared operation.

### 2. Capture the outputs the other layers need

```bash
export AWS_REGION=$(terraform output -raw aws_region)
export ANSIBLE_SSM_BUCKET=$(terraform output -raw logs_bucket)
export TARGET_GROUP_ARN=$(terraform output -raw target_group_arn)
terraform output verification_commands      # copy-paste posture checks
```

### 3. Configure the origin fleet (no SSH, SSM only)

```bash
cd ../ansible
ansible-inventory --graph                                   # confirm discovery
ansible-playbook playbooks/security_hardening.yml --check    # dry run first
ansible-playbook playbooks/security_hardening.yml
ansible-playbook playbooks/streaming_server.yml              # rolling, ALB-aware
ansible-playbook playbooks/monitoring_agent.yml
```

### 4. Deploy the Kubernetes workload

```bash
cd ..
eval "$(cd terraform && terraform output -raw kubeconfig_command)"

kubectl apply -f kubernetes/namespace.yaml
kubectl apply -f kubernetes/network-policy.yaml          # deny-by-default BEFORE workloads
kubectl apply -f kubernetes/streaming-deployment.yaml
kubectl apply -f kubernetes/streaming-service.yaml
kubectl apply -f kubernetes/hpa.yaml
kubectl apply -f kubernetes/pod-disruption-budget.yaml

kubectl -n streaming rollout status deploy/streaming-api
```

### 5. Verify the security posture

```bash
cd terraform
terraform output -json verification_commands | jq -r 'to_entries[] | "\(.key):\n  \(.value)\n"'
```

The map includes checks that the `quarantine` security group still has zero rules, that the
private NACL's 1–99 window is intact, that containment is still in `DRY_RUN`, that GuardDuty is
enabled with all protection features, and that no security group anywhere exposes port 22.

### 6. Exercise the responders safely

```bash
# Classify current traffic without changing anything.
aws lambda invoke --function-name netflix-stream-prod-traffic-monitor \
  --payload '{}' /dev/stdout

# Containment plan for a suspect instance - prints, does not act (DRY_RUN=true).
aws lambda invoke --function-name netflix-stream-prod-threat-response \
  --payload '{"instance_ids":["i-0123456789abcdef0"]}' /dev/stdout
```

### Teardown

```bash
cd terraform
terraform destroy      # set aurora_deletion_protection = false first
```

`terraform destroy` will not remove the versioned content bucket while objects remain — that is
intentional. Empty it deliberately rather than letting IaC delete master content.

---

## Operating the platform

* **Dashboard** — `terraform output dashboard_url` opens the 11-widget CloudWatch board: request
  rate, 4xx/5xx, p95 playback latency, origin CPU, ASG capacity vs. max, WAF blocked vs. allowed,
  GuardDuty findings by severity, flow-log rejects, and Lambda health.
* **Alarms → runbook** — every alarm description ends with a runbook section number. `docs/runbook.md`
  is organised on exactly those numbers (1.1 – 5.1), so the pager tells you which page to open.
* **Composite alarm** — `platform_under_attack` fires only when an error/latency signal coincides
  with a security signal. That combination is what distinguishes a bad deploy from an attack, and
  it is the one alarm allowed to wake a human at 03:00.

---

## Design decisions and trade-offs

| Decision | Alternative rejected | Why |
| --- | --- | --- |
| NAT gateway **per AZ** | One shared NAT gateway | A shared NAT makes every AZ depend on one AZ. The extra hourly cost buys independent failure domains for a platform whose whole value is availability. |
| Aurora **provisioned** writer + 2 readers | Aurora Serverless v2 | Streaming metadata load is high-baseline and spiky-on-top; provisioned instances give predictable p99 and let readers be placed per AZ. (The two configurations are also mutually exclusive in the provider.) |
| Origin re-encryption on **:8443** | Plaintext HTTP from ALB to origin | "Inside the VPC" is not a trust boundary in a zero-trust model. The CPU cost is negligible next to segment I/O. |
| **NACL** denies for automated blocking | Security-group-only blocking | Security groups have no deny semantics. NACLs give a stateless, subnet-wide choke point, and reserving rules 1–99 keeps automation and humans out of each other's way. |
| Containment Lambda is **manual by default** | Auto-quarantine on any finding | One false positive would take a production origin offline. One click from the runbook is auditable and still fast. |
| Logs bucket uses **AES256**, not the CMK | Uniform CMK everywhere | Several AWS log-delivery principals cannot write through a customer-managed key. Encrypting with an unusable key would silently break the audit trail — the worse outcome. |
| **No SSH at all** (`sshd` disabled) | Hardened SSH + bastion | SSM Session Manager gives logged, IAM-authorised, keyless access. Removing the daemon removes the entire attack surface and the key-rotation problem with it. |
| Python responders use **stdlib + boto3 only** | requests / third-party SDKs | Lambda already ships boto3. Zero extra dependencies means no layer to build and no transitive supply-chain surface in the code that responds to incidents. |

---

## Portfolio signal

### Zero Trust Networking + Resilience + Distributed Systems

**Zero Trust Networking.** The perimeter is not a firewall, it is a set of composed controls:
three subnet tiers with an isolated data tier that has *no route* to the internet, NACLs and
security groups that default to deny, SG-reference rules instead of CIDR allow-lists, IMDSv2
enforcement plus an explicit Kubernetes egress deny to `169.254.169.254`, TLS on every hop
including ALB→origin and app→Aurora, IAM roles scoped to resource ARNs with condition keys, and no
interactive SSH anywhere in the estate. Trust is granted per identity and per flow, and every flow
is logged.

**Resilience.** Surge behaviour is engineered, not hoped for: per-AZ NAT gateways, three-AZ
subnets, an ASG with a dedicated emergency scale-out policy, an HPA that scales up fast and down
slowly, a PodDisruptionBudget that keeps two thirds of playback capacity through node rotation, and
a traffic classifier that refuses to scale into abusive load. Twelve alarms and one composite alarm
feed a runbook whose sections are referenced directly from the alarm definitions.

**Distributed Systems.** The platform spans EC2, EKS, Aurora, S3 and Lambda across three
Availability Zones, and the automation is written for that reality: idempotent containment,
race-tolerant NACL rule allocation with eviction, an SQS dead-letter queue on event delivery,
bounded scan ceilings with explicit `truncated` coverage reporting, rolling Ansible deployments
that drain and re-register ALB targets, and `DRY_RUN`-first responders. These are the failure modes
that only appear at scale, and they are handled in code rather than in a comment.

---

**Author:** Christian Gallon — Cloud Security Engineer / DevOps Engineer
**Repository:** `netflix-secure-streaming-platform`

> This is a portfolio project. The infrastructure is real, deployable Terraform against a real AWS
> account; the streaming application itself is represented by an nginx origin and containerised API
> stand-in so the security, networking and resilience engineering stays the subject.
