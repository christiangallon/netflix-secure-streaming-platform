# Architecture — Netflix-Inspired Secure Streaming & Traffic Defense Platform

This document explains *why* the platform is shaped the way it is. It is written for the engineer
who has to extend it, review it, or be paged by it — not as a marketing overview.

**Contents**

1. [Design principles](#1-design-principles)
2. [Network topology](#2-network-topology)
3. [Request path — a segment request end to end](#3-request-path--a-segment-request-end-to-end)
4. [Compute model](#4-compute-model)
5. [Data architecture](#5-data-architecture)
6. [Identity and access model](#6-identity-and-access-model)
7. [Detection and response pipeline](#7-detection-and-response-pipeline)
8. [Traffic defence: surge vs. abuse](#8-traffic-defence-surge-vs-abuse)
9. [Observability model](#9-observability-model)
10. [Failure domains and resilience analysis](#10-failure-domains-and-resilience-analysis)
11. [Scaling model and capacity maths](#11-scaling-model-and-capacity-maths)
12. [Cost posture](#12-cost-posture)
13. [Known limitations and roadmap](#13-known-limitations-and-roadmap)

---

## 1. Design principles

| Principle | Concrete expression in this repo |
| --- | --- |
| **The network is not a trust boundary** | TLS on every hop, including ALB→origin (`:8443`) and app→Aurora (`rds.force_ssl=1`). Security-group rules reference other security groups, never CIDR ranges between tiers. |
| **Default deny, then allow narrowly** | Three NACLs whose last rule is deny-all; five Kubernetes NetworkPolicies starting from deny ingress *and* egress; nginx `location / { return 404; }`. |
| **Remove the attack surface, don't harden it** | `sshd` is stopped, disabled and module-blacklisted rather than hardened-and-left-running. There is no bastion host and no key material to rotate. |
| **Automation must be bounded** | Every responder is idempotent, scoped to specific ARNs, and `DRY_RUN`-first. Automated NACL denies live inside a reserved rule-number window so they cannot collide with human policy. |
| **Detection is worthless without a wired response** | Every alarm description ends with a `docs/runbook.md` section number. The composite alarm exists so the page means "attack", not "something is red". |
| **Posture and capacity change together** | One Terraform root module owns the perimeter, the workload, the detection controls and the alarms — so widening a security group and adding capacity are reviewed in the same diff. |

---

## 2. Network topology

### 2.1 Address plan — `10.40.0.0/16`

A `/16` is carved into nine `/20`s (4 091 usable addresses each), three per tier, one per
Availability Zone. `/20` is deliberately generous: EKS with the VPC CNI assigns a VPC IP to every
pod, and IP exhaustion in a node subnet is a self-inflicted outage that only appears at peak.

| Tier | AZ a | AZ b | AZ c | Route to internet | Occupants |
| --- | --- | --- | --- | --- | --- |
| **Public** | `10.40.0.0/20` | `10.40.16.0/20` | `10.40.32.0/20` | IGW (in and out) | ALB nodes, one NAT gateway per AZ |
| **Private** | `10.40.48.0/20` | `10.40.64.0/20` | `10.40.80.0/20` | Egress only, via that AZ's NAT | EC2 origin ASG, EKS nodes, VPC-attached Lambda |
| **Isolated** | `10.40.96.0/20` | `10.40.112.0/20` | `10.40.128.0/20` | **None — no IGW, no NAT route** | Aurora PostgreSQL cluster |

The isolated tier's route table contains only the implicit local route. There is no exfiltration
path from the database subnets to the internet *even if* a security group is later widened by
mistake. That property is structural, not policy-based, which is why it is the control I trust most
in the design.

`10.40.144.0/20` – `10.40.255.0/20` are intentionally unallocated: room for a future
Transit Gateway attachment, a dedicated packager tier, or a fourth AZ without renumbering.

### 2.2 Layered network controls

```
     ┌──────────────────────────────────────────────────────────────────┐
  L7 │ WAFv2 web ACL — 10 rules, evaluated in priority order            │
     ├──────────────────────────────────────────────────────────────────┤
  L4 │ Security groups — stateful, allow-only, SG-to-SG references      │
     ├──────────────────────────────────────────────────────────────────┤
  L3 │ Network ACLs — stateless, allow AND deny, subnet-wide            │
     │      private NACL: rules 1-99  = automation (GuardDuty denies)   │
     │                    rules 100+  = human-authored allow rules      │
     ├──────────────────────────────────────────────────────────────────┤
  L3 │ Route tables — the isolated tier simply has nowhere to go        │
     └──────────────────────────────────────────────────────────────────┘
```

Security groups cannot express "deny". That single limitation is why NACLs are in this design at
all: when `guardduty_processor.py` needs to shut a source IP out of the entire private tier in one
call, only a NACL can do it. Reserving rule numbers 1–99 for automation means the responder never
has to reason about what a human put at rule 120 during an incident.

### 2.3 VPC endpoints

Interface endpoints for SSM, `ssmmessages`, `ec2messages`, KMS, Secrets Manager, CloudWatch Logs
and monitoring; gateway endpoints for S3 and DynamoDB. Two reasons, in order of importance:

1. **Security** — SSM management traffic, secret retrieval and log shipping never traverse the NAT
   gateway or the public internet, so those flows remain available even if the platform's egress is
   deliberately cut during containment.
2. **Cost** — S3 segment reads through a gateway endpoint avoid NAT data-processing charges, which
   at streaming volumes is the single largest avoidable line item in the network bill.

---

## 3. Request path — a segment request end to end

```
 viewer
   │  ① DNS → ALB (public tier, 3 AZs)
   ▼
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ ② AWS WAFv2, evaluated in priority order:                                  │
 │      1  IPSetBlockList              BLOCK  ← written by the responder      │
 │      2  GeoBlockList                BLOCK  ← var.blocked_country_codes     │
 │      3  RateLimitPerIP              BLOCK + Retry-After header             │
 │      4  RateLimitManifestEndpoint   BLOCK  ← tighter limit on /manifests/  │
 │      5  AWSCommonRuleSet            BLOCK  (SizeRestrictions_BODY,         │
 │                                             NoUserAgent_HEADER excluded)   │
 │      6  AWSKnownBadInputs           BLOCK                                  │
 │      7  AWSIpReputationList         BLOCK                                  │
 │      8  AWSSQLiRuleSet              BLOCK                                  │
 │      9  AWSLinuxRuleSet             BLOCK                                  │
 │     10  AWSAnonymousIpListCount     COUNT  ← VPN/TOR users are customers   │
 └───────────────────────────────┬────────────────────────────────────────────┘
                                 │ ③ ALB terminates TLS 1.3, logs to S3
                                 ▼
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ ④ HTTPS :8443 to the origin fleet (private tier)                           │
 │    nginx: limit_conn + limit_req zones, proxy_cache_path,                   │
 │           /manifests/ short TTL · /segments/ immutable · default 404        │
 │           JSON access log → CloudWatch agent → metric filters               │
 └───────────────────────────────┬────────────────────────────────────────────┘
                    ┌────────────┴─────────────┐
                    ▼                          ▼
       ⑤ S3 content bucket          ⑥ Aurora (isolated tier)
          via gateway endpoint         entitlement / session lookup
          SSE-KMS, versioned           TLS enforced, reader endpoint
          server access logs           for read-heavy paths
```

Rule 10 is a **COUNT**, not a BLOCK, and that is a product decision expressed in
infrastructure: a large share of legitimate subscribers watch through a VPN. Blocking anonymous IP
ranges would be excellent security and terrible business. Counting them gives the signal without
the churn, and the count feeds the abuse classifier.

### 3.1 Two caching layers, two TTL philosophies

| Path | nginx cache TTL | Rationale |
| --- | --- | --- |
| `/manifests/` | seconds | Manifests change during live events; a stale manifest breaks playback continuity. Short TTL still absorbs the thundering herd at a premiere, which is where manifest requests spike *before* segment requests. |
| `/segments/` | immutable, long | Segments are content-addressed and never change. Caching them aggressively is the difference between a survivable origin and a melted one. |

---

## 4. Compute model

### 4.1 Why both EC2 and EKS

This is not indecision — the two workloads have genuinely different shapes:

* **EC2 Auto Scaling group (nginx origin)** — long-lived connections, large sequential I/O, and a
  cache that is only useful if it stays warm. Node churn destroys cache hit ratio, so a fleet with
  a slow, deliberate replacement policy is correct.
* **EKS managed node group (streaming API / packager)** — short-lived request/response work with
  bursty concurrency. Fast horizontal scaling and per-pod isolation matter far more than warm
  local state.

Both live in the private tier and both are governed by the same identity and network model, which
is the point: the security architecture does not fork just because the compute substrate does.

### 4.2 Origin fleet hardening

| Control | Where |
| --- | --- |
| IMDSv2 required, hop limit 1 | `terraform/ec2.tf` launch template metadata options |
| Encrypted EBS with the platform CMK | launch template block device mappings |
| Instance refresh on template change | `aws_autoscaling_group.instance_refresh` |
| Bootstrap via `templates/streaming_bootstrap.sh.tftpl` | installs SSM agent + CloudWatch agent only; configuration is Ansible's job |
| Ongoing configuration via Ansible over SSM | `ansible/roles/streaming`, `ansible/roles/security` |

Deliberate split: Terraform makes an instance *manageable*, Ansible makes it *correct*. Baking
application configuration into user-data means every configuration change is an instance
replacement, which for a cache-warm origin fleet is a capacity event.

### 4.3 EKS posture

| Setting | Value | Why |
| --- | --- | --- |
| Version | 1.29 | Node group and addons pinned to the same minor. |
| API endpoint | private only | The control plane is reachable from the VPC (and via SSM port-forward), not the internet. |
| Secrets | envelope-encrypted with the platform CMK | etcd at rest is not sufficient protection for entitlement secrets. |
| Control-plane logs | all types enabled | `audit` and `authenticator` feed the privilege-escalation metric filter. |
| Node group | managed, private subnets, no public IPs | |
| Pod security | PSA `restricted`, non-root, read-only root FS, all capabilities dropped | `kubernetes/namespace.yaml`, `streaming-deployment.yaml` |
| Pod networking | 5 NetworkPolicies, default deny both directions, explicit IMDS deny | `kubernetes/network-policy.yaml` |

The IMDS egress deny deserves special mention: SSRF from an edge service to
`169.254.169.254` is the single most common path from "interesting bug" to "cloud account
compromise". IMDSv2 raises the bar at the host, and the NetworkPolicy removes the route entirely
for pods that have IRSA credentials anyway.

---

## 5. Data architecture

### 5.1 Aurora PostgreSQL

```
 isolated tier (no internet route)
 ┌──────────────────────────────────────────────────────────────┐
 │  writer   (az a)  ── streaming-writer.<...>.rds.amazonaws.com │
 │  reader 1 (az b)  ┐                                          │
 │  reader 2 (az c)  ┴─ streaming-reader.<...> (round robin)     │
 │                                                              │
 │  storage: 6 copies across 3 AZs, KMS-encrypted               │
 │  backups: var.aurora_backup_retention_days, encrypted        │
 │  params : rds.force_ssl = 1, logging + slow-query capture    │
 │  creds  : Secrets Manager, rotation-ready                    │
 └──────────────────────────────────────────────────────────────┘
```

**Provisioned, not Serverless v2.** Streaming metadata load is high-baseline with spikes on top;
provisioned instances give predictable p99 latency, and pinning one reader per AZ means a reader
failure is an AZ-local event. (The provider also treats
`serverlessv2_scaling_configuration` and provisioned instance classes as mutually exclusive, so the
choice has to be made explicitly rather than hedged.)

Applications reach Aurora through IAM-scoped Secrets Manager retrieval over a VPC interface
endpoint — no credentials in user-data, in AMIs, or in Kubernetes Secrets.

### 5.2 S3 buckets — and why they are encrypted differently

| Bucket | Encryption | Other controls |
| --- | --- | --- |
| **Content** | SSE-KMS with the customer-managed platform key | Versioning, lifecycle transitions, `aws:SecureTransport` deny, full public-access block, server access logging enabled |
| **Logs** | **SSE-S3 (AES256)** | Bucket policy granting the ALB, flow-log, and WAF log-delivery principals write access; retention lifecycle; public-access block |

The asymmetry is intentional and worth stating plainly: several AWS log-delivery service principals
cannot write objects through a customer-managed KMS key. Insisting on a uniform CMK would silently
break the audit trail — and losing the evidence is a worse security outcome than encrypting logs
with an AWS-managed key. This is documented inline in `terraform/s3.tf` so nobody "fixes" it later.

---

## 6. Identity and access model

```
 ┌───────────────────────────────┐   AssumeRole (ec2.amazonaws.com)
 │ origin instance role          │◄── EC2 origin fleet
 │  • SSM core (managed)         │
 │  • s3:GetObject on content/*  │
 │  • cloudwatch:PutMetricData   │  condition: namespace = <project>/streaming
 └───────────────────────────────┘

 ┌───────────────────────────────┐   AssumeRole (lambda.amazonaws.com)
 │ responder Lambda roles        │◄── the four Python responders
 │  • ec2:*NetworkAclEntry       │  resource: the private NACL only
 │  • wafv2:Update*IPSet         │  resource: the blocklist set only
 │  • autoscaling:ExecutePolicy  │  resource: the emergency policy's ASG only
 │  • sns:Publish                │  resource: the alerts topic only
 └───────────────────────────────┘

 ┌───────────────────────────────┐   AssumeRoleWithWebIdentity (EKS OIDC)
 │ IRSA streaming role           │◄── pods in namespace `streaming`,
 │  • s3:GetObject on content/*  │    bound to one service account
 │  • secretsmanager:GetSecret*  │
 └───────────────────────────────┘

 ┌───────────────────────────────┐   AssumeRole (human, break-glass)
 │ incident_responder            │
 │  • ec2:CreateSnapshots + tags │  forensic capture
 │  • iam:GetInstanceProfile /   │  resolve an instance to its role before
 │    GetRolePolicy              │  revoking sessions
 │  • autoscaling:Describe* +    │  emergency capacity, scoped to the ASG ARN
 │    ExecutePolicy              │
 └───────────────────────────────┘
```

Three rules hold across every policy in `terraform/iam.tf`:

1. **No `Resource: "*"`** except where the AWS API genuinely does not support resource-level
   permissions — and each of those is annotated with why.
2. **Condition keys narrow what ARNs cannot.** `cloudwatch:namespace`,
   `aws:TokenIssueTime`, and tag conditions do the work that resource ARNs can't.
3. **Break-glass is a role, not a wildcard.** `incident_responder` exists so that during an
   incident nobody needs to attach `AdministratorAccess` "just for now" — the permanent hole that
   most post-incident reviews eventually find.

---

## 7. Detection and response pipeline

```
 ┌───────────────┐
 │   GuardDuty   │ detector: S3 protection, EKS audit logs,
 │               │ EKS runtime monitoring, malware protection,
 │               │ 15-minute publishing, suppression filter for
 │               │ known-benign findings (severity < 4)
 └───────┬───────┘
         │ finding event
         ▼
 ┌───────────────┐         ┌──────────────────────────────────────┐
 │  EventBridge  │────────►│  guardduty-processor  (VPC-attached) │
 │     rule      │         │                                      │
 └───────┬───────┘         │  1. normalise EventBridge OR SNS     │
         │                 │     envelope                         │
         │ DLQ             │  2. extract remote IP from           │
         ▼                 │     service.action (4 action shapes) │
 ┌───────────────┐         │  3. is_blockable?  skip private /    │
 │  SQS DLQ      │         │     RFC-5737 doc ranges / own CIDRs  │
 └───────────────┘         │  4. insert NACL DENY in rules 1-99,  │
                           │     LRU-evict the oldest, tolerate   │
                           │     concurrent-modification races    │
                           │  5. add to the WAF blocklist IP set  │
                           │  6. SNS + Slack (urllib, no deps)    │
                           └──────────────────┬───────────────────┘
                                              ▼
                                     SNS security-alerts topic
                                     → e-mail subscriptions
                                     → Slack webhook
                                     → (optional) threat-response
```

The DLQ matters more than it looks: if the responder is broken, the finding events must not
evaporate. A silent detection pipeline is worse than no pipeline, because you believe you are
covered.

### 7.1 Containment — `threat_response.py`

Ordered so that evidence survives the response:

1. **Isolate** — replace the instance's security groups with the pre-created `quarantine` group
   (zero ingress, zero egress). The instance stays running; RAM-resident evidence survives.
2. **Tag** — `SecurityStatus=quarantined`, incident ID, timestamp, and the original security-group
   IDs so the action is reversible.
3. **Snapshot** — one consistent `CreateSnapshots` set across all attached volumes, tagged for
   forensics.
4. **Revoke sessions** — attach an inline `AWSRevokeOlderSessions` deny policy to the instance's
   role, keyed on `aws:TokenIssueTime`, so credentials already exfiltrated stop working. This is
   the step people forget; isolating the host does nothing about the keys that already left it.
5. **Report** — structured SNS summary of every action, including the ones skipped as already-done.

Idempotent throughout, so a double-invocation from a retrying pager is safe. `DRY_RUN=true` by
default; the CLI requires `--execute`.

### 7.2 Content-access auditing — `content_access_auditor.py`

S3 server access logs are tokenised with a regex (26 fields, quoted-string aware) and aggregated
into actor profiles keyed on **(requester, source IP)** — the pair matters, because one leaked
credential used from twenty IPs and twenty credentials from one IP are different incidents.

| Detector | Signal | What it catches |
| --- | --- | --- |
| `VOLUME` | total bytes served to one actor | Bulk library ripping. |
| `REQUEST_RATE` | requests per minute | Automated harvesting. |
| `ENUMERATION` | distinct assets touched | Catalogue walking — the tell-tale of a scraper vs. a viewer, who watches *few* assets *a lot*. |
| `AFTER_HOURS` | operator-style access outside business hours | Insider or stolen-credential use. |
| `ACCESS_DENIED_SPIKE` | 403 ratio | Key probing and expired-entitlement replay. |
| `WEAK_TLS` | TLS < 1.2 | Legacy or forged clients; also a compliance finding. |

Keys are collapsed to their first two path components so a title with 5 000 segments counts as one
asset. Without that, every legitimate viewer looks like an enumeration attack — the classic reason
these detectors get switched off in real deployments.

The scan is capped at 2 000 objects per run and the cap is reported as `coverage.truncated` rather
than hidden. A detector that silently analyses 3 % of the logs is worse than no detector.

---

## 8. Traffic defence: surge vs. abuse

Every five minutes `traffic_monitor.py` issues **one** `get_metric_data` call containing nine
queries (request count, 4xx, 5xx, p95 latency, healthy hosts, origin CPU, WAF blocked, WAF allowed,
ASG capacity) and classifies the platform:

```
                    request rate ≫ baseline
                              │
             ┌────────────────┴─────────────────┐
             │                                  │
   4xx ratio normal,                  4xx ratio elevated OR
   WAF block ratio normal             WAF block ratio elevated
             │                                  │
             ▼                                  ▼
        ╔═════════╗                        ╔═════════╗
        ║  SURGE  ║                        ║  ABUSE  ║
        ╚═════════╝                        ╚═════════╝
   execute emergency_scale_out      DO NOT SCALE OUT.
   publish SurgeDetected metric     Notify, tighten WAF, page security.
   notify #streaming-ops            Scaling here pays the attacker's bill
                                    and never converges.

   request rate normal but 5xx / latency / healthy-host count bad
                              │
                              ▼
                        ╔════════════╗
                        ║  DEGRADED  ║  page on-call — this is a platform
                        ╚════════════╝  fault, not a traffic problem

   everything within band → HEALTHY: publish derived metrics only
```

This classifier is the intellectual centre of the project. "Scale out on high CPU" is the default
reflex of every autoscaling tutorial, and under an L7 flood it is precisely the wrong action: it
converts an attack into an unbounded bill while the attacker simply raises their request rate to
match. Separating *demand* from *abuse* before choosing a response is what makes the platform's
traffic defence real rather than decorative.

The derived metrics (`ErrorRatio`, `WafBlockRatio`, `RequestsPerHealthyHost`,
`TrafficState`) are published to `<project>/streaming` so the dashboard and alarms can reason about
ratios rather than raw counts — ratios are the only thing that stays meaningful across a 20× traffic
range.

---

## 9. Observability model

### 9.1 Log flows

| Source | Destination | Consumer |
| --- | --- | --- |
| nginx JSON access/error logs | CloudWatch Logs (via CW agent) | 2 metric filters, dashboard log widgets |
| VPC flow logs | S3 **and** CloudWatch Logs | reject-surge metric filter; long-term forensics in S3 |
| ALB access logs | S3 | ad-hoc Athena investigation |
| WAF logs | CloudWatch Logs `aws-waf-logs-*` | blocked-request analysis (the prefix is a service requirement) |
| EKS control-plane logs | CloudWatch Logs | privilege-escalation metric filter |
| S3 server access logs | logs bucket | `content_access_auditor.py` |
| `auditd` | local, immutable ruleset (`-e 2`) | on-host forensics after containment |
| Lambda logs | per-function log groups, retention-bounded | responder debugging |

### 9.2 Metric filters → alarms

| Metric filter | Alarm | Runbook |
| --- | --- | --- |
| `forbidden_segment_requests` (403s on `/segments/`) | `forbidden_segment_surge` | 4.1 |
| `privilege_escalation` (EKS audit + IAM patterns) | `privilege_escalation_attempts` | 4.2 |
| `origin_5xx` | `elevated_5xx` | 3.2 |
| — (VPC flow log rejects) | `vpc_flow_rejects` | 4.3 |

### 9.3 The twelve alarms and the composite

| Alarm | Class | Runbook |
| --- | --- | --- |
| `guardduty_high_findings` | security | 1.1 |
| `platform_under_attack` (composite) | security + availability | 1.2 |
| `origin_cpu_high` | capacity | 2.1 |
| `unhealthy_targets` | availability | 2.2 |
| `asg_at_max_capacity` | capacity | 2.3 |
| `elevated_4xx_rate` | quality | 3.1 |
| `elevated_5xx` | availability | 3.2 |
| `playback_latency_p95` | quality | 3.3 |
| `forbidden_segment_surge` | content protection | 4.1 |
| `privilege_escalation_attempts` | security | 4.2 |
| `vpc_flow_rejects` | security | 4.3 |
| `responder_lambda_errors` | meta | 5.1 |

`platform_under_attack` fires only when a security signal coincides with an availability or quality
signal. That conjunction is the difference between "a bad deploy" and "we are being attacked", and
it is the only alarm in the system with the authority to wake someone at 03:00.

`responder_lambda_errors` is the meta-alarm: it watches the watchers. Automation you cannot see
failing is automation you cannot rely on.

### 9.4 Dashboard

An eleven-widget CloudWatch dashboard grouped so the eye moves from symptom to cause: traffic and
error rates first, then latency and capacity, then WAF and GuardDuty, then responder health.

---

## 10. Failure domains and resilience analysis

| Failure | Blast radius | Recovery |
| --- | --- | --- |
| One origin instance dies | ~1/N of origin capacity; cache partially cold | ALB health check ejects it in ~30 s; ASG replaces it; `minAvailable`-style capacity held by desired count |
| One AZ becomes impaired | ~1/3 of origin and node capacity | ALB stops routing to that AZ; per-AZ NAT means the other two AZs keep egress; Aurora fails over if the writer was there |
| Aurora writer fails | Writes pause during failover (typically < 60 s) | Automatic promotion of a reader; the writer endpoint follows |
| A NAT gateway fails | Egress for one AZ only | The other two AZs are unaffected — the entire reason for per-AZ NAT |
| EKS node group scaling limit hit | New pods pend | `asg_at_max_capacity` alarm → runbook 2.3 |
| A responder Lambda fails | Detection continues; automated action stops | Events land in the SQS DLQ; `responder_lambda_errors` → runbook 5.1; manual runbook steps are documented for every automated action |
| Bad nginx config pushed | **None** | `validate: nginx -t -c %s` fails the Ansible task before the file is installed; rolling `serial: 25%` with `max_fail_percentage: 0` halts the play |
| Bad sshd config pushed | **None** | `sshd -t -f %s` validation, and `sshd` is disabled anyway |
| Automated NACL denies exhaust the window | Oldest automated deny is evicted | LRU eviction inside rules 1–99; human rules at 100+ are never touched |
| Region loss | Total | Out of scope for this build — see [§13](#13-known-limitations-and-roadmap) |

### 10.1 Deployment safety

* **Ansible** — `serial: 25%` with `max_fail_percentage: 0`, and each batch is deregistered from
  the ALB target group, configured, re-registered, and only counted as done once the target reports
  `healthy`. A failing batch stops the play rather than rolling the fault across the fleet.
* **Kubernetes** — rolling update plus `PodDisruptionBudget: minAvailable 67%`, so voluntary
  disruptions (node rotation, cluster upgrade) can never take playback capacity below two thirds.
* **Terraform** — ASG instance refresh replaces instances gradually when the launch template
  changes, rather than all at once.

---

## 11. Scaling model and capacity maths

### 11.1 Three scaling responses, on purpose

| Policy | Trigger | Behaviour |
| --- | --- | --- |
| Target tracking on CPU | `var.streaming_target_cpu_utilization` | Steady-state, smooth, the everyday case. |
| Step scaling on request count per target | sustained request growth | Faster than CPU, because a cache-serving origin's request rate rises before its CPU does. |
| `emergency_scale_out` | invoked by `traffic_monitor.py` on **SURGE only** | Large step, short cooldown — for the premiere minute, not for a slow afternoon ramp. |

Three policies exist because a premiere and a Tuesday afternoon are different problems, and a
single target-tracking policy tuned for one is wrong for the other. Critically, the emergency policy
is reachable only through the classifier, so it can never fire on abusive traffic.

### 11.2 Kubernetes autoscaling

`hpa.yaml`: min 3, max 40 replicas, with deliberately asymmetric behaviour — aggressive
`scaleUp` (short stabilisation window, large percentage steps) and conservative `scaleDown` (long
stabilisation window). Scaling up late costs playback failures; scaling down early costs another
scale-up. The asymmetry prices those two errors correctly.

Minimum 3 replicas across 3 AZs via topology spread constraints, so a single-AZ event never leaves
the workload without a healthy replica.

### 11.3 Where the ceilings are

| Resource | Ceiling | Notes |
| --- | --- | --- |
| Origin ASG | `var.streaming_asg_max_size` | Alarmed at max via `asg_at_max_capacity` — hitting the ceiling should page, not silently throttle. |
| EKS nodes | `var.eks_node_max_size` | Pod density also bounded by ENI limits per instance type. |
| Pod IPs | `/20` per private subnet | The reason the subnets are `/20` and not `/24`. |
| WAF rate limit | `var.waf_rate_limit_per_5min` per IP | Per-IP, so a distributed flood needs the IP-set and NACL paths too. |
| Aurora connections | instance class dependent | Use the reader endpoint for read-heavy paths; connection pooling is an application concern. |

---

## 12. Cost posture

Choices where security or resilience was deliberately bought with money, and where it wasn't:

| Choice | Cost effect | Justification |
| --- | --- | --- |
| NAT gateway per AZ (3×) | + hourly × 3 | Removes a cross-AZ dependency. Non-negotiable for an availability-critical platform. |
| S3 + DynamoDB gateway endpoints | **saves** NAT data-processing | Free endpoints; segment reads are the biggest data flow in the system. |
| Interface endpoints (7) | + hourly each | Keeps management, secrets and log traffic off the internet; also keeps SSM working during containment. |
| Aurora provisioned (3 instances) | higher than Serverless at low load | Predictable p99; per-AZ reader placement. |
| GuardDuty with all protection features | usage-based | The malware and EKS runtime features are what detect the compromise this whole design assumes will eventually happen. |
| VPC flow logs to S3 **and** CloudWatch | duplicated storage | S3 for cheap long retention and Athena; CloudWatch only for the reject-surge metric filter, with short retention. |
| Log retention driven by variables | tunable | `flow_log_retention_days` and `log_retention_days` exist so retention is a reviewed decision, not an accident. |
| nginx segment caching | **saves** S3 GET + egress | The largest single cost saving in the design. |

---

## 13. Known limitations and roadmap

Stated plainly, because a design document that lists no gaps is not a design document.

| Limitation | Impact | Intended direction |
| --- | --- | --- |
| Single region | No region-failure survivability | Multi-region active/passive: cross-region Aurora global database, S3 CRR for content, Route 53 health-check failover. |
| No CDN in front of the ALB | Origin absorbs all viewer traffic | CloudFront with signed URLs/cookies and OAC — the correct next layer for both cost and DDoS absorption, and where signed-URL entitlement enforcement belongs. |
| Self-signed origin TLS certificate | Origin identity is not attested | ACM Private CA issuing origin certificates, with ALB backend verification. |
| Local Terraform state by default | Unsafe for team use | The S3 + DynamoDB backend is written and commented in `providers.tf`; enable before any shared operation. |
| Containment is manual by default | Slower response to a live compromise | `enable_automated_containment = true` wires EventBridge straight to `threat_response`. Deliberately off until the account has a false-positive baseline. |
| No signed-URL enforcement on segments | Entitlement is checked at the API, not at the object | Belongs with the CDN work above. |
| Aurora secret rotation not scheduled | Manual rotation | Attach a rotation Lambda to the existing Secrets Manager secret. |
| No chaos/game-day automation | Resilience claims are reasoned, not proven | FIS experiments: AZ impairment, instance termination, latency injection — driven from the runbook's DR procedures. |
| No CI pipeline in this repo | Validation is local (`fmt`, `validate`, self-tests) | GitHub Actions: `terraform fmt -check`, `validate`, `tfsec`/`checkov`, `ansible-lint`, `ruff`, and the Python self-tests on every PR. |

---

**See also:** [`../README.md`](../README.md) for deployment steps and the control matrix, and
[`runbook.md`](runbook.md) for the numbered response procedures referenced by every alarm.
