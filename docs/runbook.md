# Operations & Incident Response Runbook

**Platform:** Netflix-Inspired Secure Streaming & Traffic Defense
**Scope:** `netflix-stream-prod` — single region, three Availability Zones

> **Section numbers in this runbook are contractual.** Every CloudWatch alarm created by
> `terraform/cloudwatch.tf` ends its description with a reference such as *"Runbook 3.2"*. The page
> you receive tells you which section to open. Renumbering a section without updating the matching
> `alarm_description` breaks the response path — change both in the same commit.

---

## 0. Before you start

### 0.1 Alarm → section index

| Alarm | Section |
| --- | --- |
| `guardduty_high_findings` | [1.1](#11-guardduty-high--critical-finding) |
| `platform_under_attack` (composite) | [1.2](#12-platform-under-attack-composite-alarm) |
| `origin_cpu_high` | [2.1](#21-origin-fleet-cpu-high) |
| `unhealthy_targets` | [2.2](#22-unhealthy-alb-targets) |
| `asg_at_max_capacity` | [2.3](#23-asg-pinned-at-max-capacity) |
| `elevated_4xx_rate` | [3.1](#31-elevated-4xx-rate) |
| `elevated_5xx` | [3.2](#32-elevated-5xx-playback-failing) |
| `playback_latency_p95` | [3.3](#33-p95-playback-latency-breach) |
| `forbidden_segment_surge` | [4.1](#41-forbidden-segment-surge--content-harvesting) |
| `privilege_escalation_attempts` | [4.2](#42-privilege-escalation-attempts) |
| `vpc_flow_rejects` | [4.3](#43-vpc-flow-log-reject-surge) |
| `responder_lambda_errors` | [5.1](#51-responder-lambda-errors) |

Also in this document: [§6 Standard procedures](#6-standard-procedures),
[§7 Disaster recovery](#7-disaster-recovery), [§8 Planned maintenance](#8-planned-maintenance),
[§9 Post-incident](#9-post-incident).

### 0.2 Environment setup — run this first, every time

```bash
cd terraform
export AWS_REGION=$(terraform output -raw aws_region)
export ASG=$(terraform output -raw autoscaling_group_name)
export TG_ARN=$(terraform output -raw target_group_arn)
export ALB_SUFFIX=$(terraform output -raw alb_arn_suffix)
export NACL_ID=$(terraform output -raw private_nacl_id)
export QUARANTINE_SG=$(terraform output -raw quarantine_security_group_id)
export DETECTOR=$(terraform output -raw guardduty_detector_id)
export IPSET_ID=$(terraform output -raw waf_blocklist_ip_set_id)
export ALERT_TOPIC=$(terraform output -raw security_alerts_topic_arn)
export LOGS_BUCKET=$(terraform output -raw logs_bucket)
terraform output -raw dashboard_url
```

### 0.3 Log group map

Host telemetry is deliberately consolidated into **one** log group with per-concern log streams, so
Logs Insights queries below always pair a log group with a `@logStream` filter.

| Log group | Streams / contents |
| --- | --- |
| `/netflix-stream/prod/streaming` | `<instance-id>/nginx/access` (JSON), `<instance-id>/nginx/error`, `<instance-id>/audit` (auditd), `<instance-id>/secure` |
| `/aws/vpc/netflix-stream-prod/flow-logs` | VPC flow logs — **REJECT traffic only**, by design (volume and cost) |
| `aws-waf-logs-netflix-stream-prod` | WAF request logs (the `aws-waf-logs-` prefix is a service requirement) |
| `/aws/eks/netflix-stream-prod-eks/cluster` | EKS control-plane logs incl. `audit` and `authenticator` |
| `/aws/lambda/netflix-stream-prod-<function>` | The four responders |
| S3 `$LOGS_BUCKET` | ALB access logs, VPC flow logs (long retention), S3 server access logs |

### 0.4 Severity definitions

| Sev | Definition | Response | Comms |
| --- | --- | --- | --- |
| **SEV1** | Playback broken for a material share of subscribers, **or** confirmed compromise / content exfiltration | Immediate, all hands | Incident channel + status page + security lead |
| **SEV2** | Degraded playback, or a HIGH/CRITICAL security finding not yet confirmed as compromise | 15 minutes | Incident channel + on-call security |
| **SEV3** | Single-instance or single-AZ fault absorbed by redundancy; suspicious-but-unconfirmed activity | Next business hour | Ticket |

### 0.5 Rules of engagement

1. **Preserve evidence before you remediate.** Snapshot and isolate; do not terminate. A terminated
   instance is an unanswerable post-incident review.
2. **Never make an emergency change outside Terraform** unless it is on the explicit list in
   [§6.6](#66-emergency-out-of-band-changes-and-how-to-repay-them) — and open the reconciliation PR
   the same day.
3. **Do not scale out in response to abusive traffic.** See [§3.1](#31-elevated-4xx-rate) and
   [§1.2](#12-platform-under-attack-composite-alarm). Scaling into an attack pays the attacker's
   bill and never converges.
4. **Every automated action in this runbook has a manual equivalent documented here**, because the
   automation is allowed to be broken (that is what [§5.1](#51-responder-lambda-errors) is for).
5. `threat_response.py` runs in **`DRY_RUN=true`** by default. Read the plan before you commit it.

---

# 1. Security incidents

## 1.1 GuardDuty HIGH / CRITICAL finding

**Alarm:** `guardduty_high_findings` — *"A HIGH or CRITICAL GuardDuty finding fired. Runbook 1.1 — 15 minute response SLA."*
**Default severity:** SEV2, escalate to SEV1 on confirmed compromise.

### Step 1 — Read the finding (target: 2 minutes)

```bash
aws guardduty list-findings --detector-id "$DETECTOR" \
  --finding-criteria '{"Criterion":{"severity":{"Gte":7},"service.archived":{"Eq":["false"]}}}' \
  --query 'FindingIds' --output text

aws guardduty get-findings --detector-id "$DETECTOR" --finding-ids <FINDING_ID> \
  --query 'Findings[0].{type:Type,sev:Severity,resource:Resource.ResourceType,
                        instance:Resource.InstanceDetails.InstanceId,
                        action:Service.Action,count:Service.Count,
                        first:Service.EventFirstSeen,last:Service.EventLastSeen}'
```

### Step 2 — Classify by finding type

| Finding family | Meaning here | Go to |
| --- | --- | --- |
| `UnauthorizedAccess:EC2/SSHBruteForce`, `.../RDPBruteForce` | Inbound brute force. **There is no SSH listener in this estate** (`sshd` is disabled by the hardening role), so this is noise against a closed port — but it proves the source is hostile. | Step 3, block only |
| `CryptoCurrencyMining:*`, `Backdoor:EC2/C&CActivity*` | **Strong compromise signal.** The host is calling out. | Step 4, contain |
| `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration*` | Instance credentials are being used off-instance. | Step 4 **and** Step 5 (session revocation is the critical step) |
| `Discovery:S3/*`, `Exfiltration:S3/*` | Content-bucket reconnaissance or exfiltration. | Step 4 + [§4.1](#41-forbidden-segment-surge--content-harvesting) |
| `Policy:IAMUser/*`, `PrivilegeEscalation:*` | Control-plane abuse. | [§4.2](#42-privilege-escalation-attempts) |
| `Impact:EC2/*`, `DefenseEvasion:*` | Active adversary on the host. | Step 4, SEV1 |

### Step 3 — Confirm the automated block landed

`guardduty_processor.py` should already have inserted a NACL deny and a WAF IP-set entry.

```bash
# Automated denies live in the reserved rule window 1-99.
aws ec2 describe-network-acls --network-acl-ids "$NACL_ID" \
  --query 'NetworkAcls[0].Entries[?RuleNumber<`100`].{n:RuleNumber,cidr:CidrBlock,action:RuleAction}'

aws wafv2 get-ip-set --scope REGIONAL --name netflix-stream-prod-blocklist \
  --id "$IPSET_ID" --query 'IPSet.Addresses'
```

If neither shows the source IP, the responder did not act. Check [§5.1](#51-responder-lambda-errors),
then block manually:

```bash
# Pick the lowest free rule number in 1-99.
aws ec2 create-network-acl-entry --network-acl-id "$NACL_ID" --rule-number 42 \
  --protocol -1 --rule-action deny --ingress --cidr-block <ATTACKER_IP>/32
```

> The responder intentionally does **not** block private RFC 1918 space, RFC 5737 documentation
> ranges, or this VPC's own CIDRs. A finding whose remote IP is internal means lateral movement —
> that is a Step 4 containment, not an IP block.

### Step 4 — Contain the instance (one-click)

Always dry-run first. The Lambda defaults to `DRY_RUN=true`, so the first invocation prints a plan:

```bash
aws lambda invoke --function-name netflix-stream-prod-threat-response \
  --cli-binary-format raw-in-base64-out \
  --payload '{"instance_ids":["i-0123456789abcdef0"],"reason":"GD finding <ID>"}' \
  /dev/stdout | jq
```

Review the plan, then commit it (requires `DRY_RUN=false` on the function, or run the CLI locally
with `--execute`):

```bash
python3 python/threat_response.py --instance-id i-0123456789abcdef0 \
  --reason "GD finding <ID>" --execute
```

What it does, in this order — evidence first, remediation second:

1. Replaces the instance's security groups with `$QUARANTINE_SG` (zero ingress, zero egress). The
   instance **keeps running** so volatile memory evidence survives.
2. Tags the instance `SecurityStatus=quarantined` plus incident ID, timestamp, and the original
   security-group IDs (so the action is reversible).
3. Takes a consistent `CreateSnapshots` set across all attached volumes, tagged for forensics.
4. Revokes in-flight IAM sessions by attaching an inline `AWSRevokeOlderSessions` deny policy to the
   instance's role, keyed on `aws:TokenIssueTime`.
5. Publishes a structured report to SNS.

It is idempotent — re-invoking after a pager retry is safe.

**Manual equivalent** if the Lambda is unavailable:

```bash
ORIG_SGS=$(aws ec2 describe-instances --instance-ids i-XXXX \
  --query 'Reservations[0].Instances[0].SecurityGroups[].GroupId' --output text)
echo "original SGs: $ORIG_SGS"     # RECORD THIS BEFORE PROCEEDING

aws ec2 modify-instance-attribute --instance-id i-XXXX --groups "$QUARANTINE_SG"
aws ec2 create-tags --resources i-XXXX \
  --tags Key=SecurityStatus,Value=quarantined Key=OriginalSecurityGroups,Value="${ORIG_SGS// /,}"
aws ec2 create-snapshots --instance-specification InstanceId=i-XXXX,ExcludeBootVolume=false \
  --description "forensic capture i-XXXX $(date -u +%FT%TZ)" \
  --tag-specifications 'ResourceType=snapshot,Tags=[{Key=Purpose,Value=forensics}]'
```

Do **not** detach the instance from the ASG before snapshotting — the ASG will replace capacity on
its own once the instance fails health checks, and detaching first can race the snapshot.

### Step 5 — Revoke and rotate credentials

```bash
# Which role did the instance hold?
PROFILE=$(aws ec2 describe-instances --instance-ids i-XXXX \
  --query 'Reservations[0].Instances[0].IamInstanceProfile.Arn' --output text)
ROLE=$(aws iam get-instance-profile --instance-profile-name "${PROFILE##*/}" \
  --query 'InstanceProfile.Roles[0].RoleName' --output text)

# Confirm the revocation policy is attached (threat_response.py does this).
aws iam get-role-policy --role-name "$ROLE" --policy-name AWSRevokeOlderSessions \
  --query 'PolicyDocument'
```

If the finding involved Aurora or Secrets Manager access, rotate the database secret
([§6.4](#64-rotate-the-aurora-master-secret)).

### Step 6 — Restore capacity and close

```bash
# Confirm the ASG has replaced the quarantined instance.
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].{desired:DesiredCapacity,instances:Instances[].{id:InstanceId,health:HealthStatus,state:LifecycleState}}'

# Archive the finding only after the write-up exists.
aws guardduty archive-findings --detector-id "$DETECTOR" --finding-ids <FINDING_ID>
```

Then complete [§9](#9-post-incident).

### Step 7 — Should containment be automated?

`enable_automated_containment = true` wires EventBridge directly to `threat_response`. Turn it on
only once the account has a **false-positive baseline**: one bad auto-quarantine during a premiere
is a self-inflicted SEV1. The default is manual-with-one-click precisely because an auditable
30-second human decision is cheaper than an unauditable 3-second wrong one.

---

## 1.2 Platform under attack (composite alarm)

**Alarm:** `platform_under_attack` — *"Correlated signals indicate an active attack rather than organic demand. Runbook 1.2 — page the on-call security engineer."*
**Severity:** SEV1. This alarm is the only one authorised to wake someone at 03:00.

It fires only when a **security** signal coincides with an **availability or quality** signal. That
conjunction is what separates "a bad deploy" from "we are being attacked".

### Step 1 — Establish which it is (target: 5 minutes)

```bash
aws lambda invoke --function-name netflix-stream-prod-traffic-monitor \
  --payload '{}' --cli-binary-format raw-in-base64-out /dev/stdout | jq '.state, .signals, .reasons'
```

| Classifier state | Meaning | Action |
| --- | --- | --- |
| `SURGE` | Real demand. Error and WAF-block ratios are normal. | [§2.1](#21-origin-fleet-cpu-high) / [§2.3](#23-asg-pinned-at-max-capacity). The composite alarm is likely a coincidence — verify, then treat as capacity. |
| `ABUSE` | Elevated 4xx and/or WAF block ratio alongside the traffic rise. | Step 2 below. **Do not scale out.** |
| `DEGRADED` | Traffic normal, platform unhealthy. | [§3.2](#32-elevated-5xx-playback-failing) — this is a platform fault. |

### Step 2 — Attack response, in escalating order

**2a. Identify the top talkers.**

```bash
aws logs start-query --log-group-name aws-waf-logs-netflix-stream-prod \
  --start-time $(( $(date +%s) - 1800 )) --end-time $(date +%s) \
  --query-string 'fields httpRequest.clientIp as ip, action
                  | stats count(*) as n by ip, action | sort n desc | limit 25'
# then: aws logs get-query-results --query-id <ID>
```

**2b. Tighten the per-IP rate limit.** Preferred first move — it is reversible and surgical.

```bash
# Terraform-managed. Lower the limit and apply; do not edit the ACL by hand.
#   terraform apply -var 'waf_rate_limit_per_5min=500' -target=aws_wafv2_web_acl.main
```

**2c. Add offenders to the WAF blocklist IP set** (the responder's own mechanism, used manually):

```bash
CUR=$(aws wafv2 get-ip-set --scope REGIONAL --name netflix-stream-prod-blocklist --id "$IPSET_ID")
TOKEN=$(echo "$CUR" | jq -r .LockToken)
ADDRS=$(echo "$CUR" | jq -c '.IPSet.Addresses + ["203.0.113.7/32"]')
aws wafv2 update-ip-set --scope REGIONAL --name netflix-stream-prod-blocklist \
  --id "$IPSET_ID" --lock-token "$TOKEN" --addresses "$ADDRS"
```

**2d. Geo-block**, if the traffic is concentrated in regions with no subscriber base:

```bash
#   terraform apply -var 'blocked_country_codes=["XX","YY"]' -target=aws_wafv2_web_acl.main
```

**2e. Subnet-wide NACL deny** for a persistent, concentrated source — rules 1–99 only:

```bash
aws ec2 create-network-acl-entry --network-acl-id "$NACL_ID" --rule-number 55 \
  --protocol -1 --rule-action deny --ingress --cidr-block 203.0.113.0/24
```

**2f. Only then consider capacity.** If the attack is absorbed and legitimate viewers are still
being harmed, scale out — after the WAF is holding, never instead of it.

### Step 3 — Communications

SEV1 requires the incident channel, the status page, and the security lead within 15 minutes.
State what is known, what is not, and the next update time. Do not speculate about attribution.

### Step 4 — Stand down

Reverse the controls in the order they were applied, most aggressive first, watching the classifier
for 15 minutes between steps. Leave the WAF rate limit at its tightened value until the write-up
decides the permanent number — then set it in Terraform so it survives.

---

# 2. Capacity and availability

## 2.1 Origin fleet CPU high

**Alarm:** `origin_cpu_high` — *"Origin fleet CPU above N% for 10 minutes. Runbook 2.1 — verify autoscaling is keeping up."*
**Severity:** SEV3, SEV2 if latency ([§3.3](#33-p95-playback-latency-breach)) is also breaching.

### Step 1 — Is this demand or abuse?

```bash
aws lambda invoke --function-name netflix-stream-prod-traffic-monitor \
  --payload '{}' --cli-binary-format raw-in-base64-out /dev/stdout | jq '.state, .signals'
```

If `ABUSE`, stop here and go to [§1.2 Step 2](#12-platform-under-attack-composite-alarm). High CPU
caused by abusive traffic must not be answered with capacity.

### Step 2 — Is autoscaling actually reacting?

```bash
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].{min:MinSize,max:MaxSize,desired:DesiredCapacity,
                                 inservice:length(Instances[?LifecycleState==`InService`])}'
aws autoscaling describe-scaling-activities --auto-scaling-group-name "$ASG" \
  --max-items 10 --query 'Activities[].{t:StartTime,s:StatusCode,d:Description}'
```

| Observation | Meaning | Action |
| --- | --- | --- |
| Desired is rising, instances are launching | Working as designed | Monitor; the alarm should clear |
| Desired == max | Ceiling reached | [§2.3](#23-asg-pinned-at-max-capacity) |
| Launches are failing | Capacity/quota/AMI problem | Read the activity `Description` — usually insufficient instance capacity in one AZ or an EC2 vCPU quota |
| Desired is flat and CPU is high | Policy not triggering | Step 3 |

### Step 3 — Force the emergency scale-out

```bash
aws autoscaling execute-policy --auto-scaling-group-name "$ASG" \
  --policy-name netflix-stream-prod-emergency-scale-out --honor-cooldown
```

### Step 4 — Check for a non-traffic cause

If CPU is high but the request rate is flat, this is not a capacity problem:

```bash
aws ssm start-session --target i-XXXX
#   top -b -n1 | head -20
#   systemctl status nginx
#   curl -s localhost:8081/nginx_status
#   journalctl -u nginx --since '30 min ago' | tail -50
```

Cache-hit collapse (a manifest TTL change, a cold fleet after a rolling deploy) and a runaway
process are the two usual answers. GuardDuty crypto-mining findings also present exactly like this
— check [§1.1](#11-guardduty-high--critical-finding).

---

## 2.2 Unhealthy ALB targets

**Alarm:** `unhealthy_targets` — *"One or more origin instances are failing ALB health checks. Runbook 2.2."*
**Severity:** SEV3 for one instance; SEV1 if healthy hosts fall below 2 per AZ.

### Step 1 — Scope it

```bash
aws elbv2 describe-target-health --target-group-arn "$TG_ARN" \
  --query 'TargetHealthDescriptions[].{id:Target.Id,az:Target.AvailabilityZone,
                                       state:TargetHealth.State,reason:TargetHealth.Reason,
                                       desc:TargetHealth.Description}'
```

| Pattern | Likely cause | Action |
| --- | --- | --- |
| One instance unhealthy | Host-local fault | Step 2 |
| All instances in one AZ unhealthy | AZ impairment or an AZ-local NAT/route problem | [§7.2](#72-availability-zone-impairment) |
| All instances unhealthy | Bad configuration rolled fleet-wide, or a dependency failure | Step 3 — treat as SEV1 |
| `Target.Timeout` | Origin overloaded | [§2.1](#21-origin-fleet-cpu-high) |
| `Target.FailedHealthChecks` with a fast reply | `/healthz` returning non-200 | Step 2 |

### Step 2 — Diagnose the host

```bash
aws ssm start-session --target i-XXXX
#   curl -sk https://localhost:8443/healthz -o /dev/null -w '%{http_code}\n'
#   curl -sk https://localhost:8443/readyz  -o /dev/null -w '%{http_code}\n'
#   systemctl status nginx && nginx -t
#   ss -lntp | grep -E '8443|8081'
#   df -h /var/cache/nginx /var/log
#   tail -50 /var/log/nginx/error.log
```

`/healthz` and `/readyz` are VPC-restricted by design. A full disk on the nginx cache path is the
most common non-obvious cause.

Fixable in place → repair, then confirm the target returns to `healthy`. Not fixable in ~10 minutes
→ let the ASG replace it:

```bash
aws autoscaling set-instance-health --instance-id i-XXXX \
  --health-status Unhealthy --no-should-respect-grace-period
```

> If the instance is under security investigation, **do not** do this. Isolate and snapshot first —
> [§1.1 Step 4](#11-guardduty-high--critical-finding).

### Step 3 — Fleet-wide unhealthy (SEV1)

1. Did a deploy just run? `git log --oneline -5` and the Ansible run history.
2. Roll back: check out the last good commit and re-run `ansible-playbook playbooks/streaming_server.yml`
   — it is rolling and ALB-aware, so it will not make things worse.
3. If the cause is a dependency (Aurora, S3, KMS), confirm with `/readyz` on any single host and go
   to [§7](#7-disaster-recovery).

---

## 2.3 ASG pinned at max capacity

**Alarm:** `asg_at_max_capacity` — *"Origin ASG is pinned at max capacity — the platform can no longer absorb additional surge. Runbook 2.3 (raise max_size / shed load)."*
**Severity:** SEV2. The platform has no headroom left; the next increment of traffic degrades playback.

This alarm exists because silently sitting at the ceiling is how a surge becomes an outage.

### Step 1 — Classify, again

```bash
aws lambda invoke --function-name netflix-stream-prod-traffic-monitor \
  --payload '{}' --cli-binary-format raw-in-base64-out /dev/stdout | jq '.state, .reasons'
```

`ABUSE` → the ceiling is protecting you. Shed load ([§1.2](#12-platform-under-attack-composite-alarm)),
do not raise it.

### Step 2 — Legitimate surge: raise the ceiling through Terraform

```bash
cd terraform
terraform apply -var 'streaming_asg_max_size=40' \
  -target=aws_autoscaling_group.streaming
```

Then verify the constraints you are about to lean on:

* **Subnet IP space** — `/20` per private subnet; check free addresses.
* **EC2 vCPU quota** — `aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A`.
* **AZ capacity** — a failing launch activity will say `InsufficientInstanceCapacity`.

Raising `max_size` out of band via the CLI is on the approved emergency list
([§6.6](#66-emergency-out-of-band-changes-and-how-to-repay-them)) — but repay it with a PR the same
day, or the next `terraform apply` will quietly scale you back down mid-event.

### Step 3 — If you cannot add capacity, shed load deliberately

Tighten the WAF rate limits ([§1.2 Step 2b](#12-platform-under-attack-composite-alarm)) and lengthen
the `/manifests/` cache TTL. A slightly stale manifest is a far better outcome than a failed
playback start.

---

# 3. Quality of experience

## 3.1 Elevated 4xx rate

**Alarm:** `elevated_4xx_rate` — *"More than 5% of requests are returning 4xx — probable credential stuffing, token replay, or a broken client release. Runbook 3.1."*
**Severity:** SEV2.

### Step 1 — Break the 4xx down by status and path

```bash
aws logs start-query --log-group-name /netflix-stream/prod/streaming \
  --start-time $(( $(date +%s) - 1800 )) --end-time $(date +%s) \
  --query-string 'fields status, uri, remote_addr, user_agent
                  | filter @logStream like /nginx\/access/
                  | filter status >= 400 and status < 500
                  | stats count(*) as n by status, uri | sort n desc | limit 30'
```

| Dominant status | Interpretation | Action |
| --- | --- | --- |
| `401` / `403` on auth paths | Credential stuffing | Step 2 |
| `403` on `/segments/` | Token replay / DRM bypass | [§4.1](#41-forbidden-segment-surge--content-harvesting) |
| `404` spread over many paths | Enumeration | [§4.1](#41-forbidden-segment-surge--content-harvesting) |
| `404` on one specific path | Broken client release or a bad packaging job | Step 3 — this is a bug, not an attack |
| `429` | Your own rate limit is biting legitimate users | Step 4 |

### Step 2 — Credential stuffing

Concentrated sources → WAF rate limit and IP set ([§1.2 Step 2](#12-platform-under-attack-composite-alarm)).
Distributed with a uniform user agent → add a WAF rule matching the signature rather than the IPs.
Notify the identity/subscriber team: successful stuffing is an account-takeover problem, not only a
traffic problem.

### Step 3 — Broken client

Correlate the spike with the client release timeline and the user-agent breakdown. If it is a single
app version, the fix is a client rollback or a server-side compatibility shim — not a security
control. Say so early and loudly, because a security response here wastes the incident.

### Step 4 — Own rate limit misfiring

If `429`s dominate and the classifier says `SURGE`, the limit is too tight for a real event. Raise
`waf_rate_limit_per_5min` through Terraform and record the new baseline in the write-up.

---

## 3.2 Elevated 5xx (playback failing)

**Alarm:** `elevated_5xx` — *"Origin fleet is returning 5xx — playback is failing for real subscribers. Runbook 3.2."*
**Severity:** SEV1 — by definition, subscribers are affected.

### Step 1 — Which layer is failing?

```bash
# ALB-generated vs. target-generated 5xx tells you where to look.
aws cloudwatch get-metric-statistics --namespace AWS/ApplicationELB \
  --metric-name HTTPCode_ELB_5XX_Count --dimensions Name=LoadBalancer,Value="$ALB_SUFFIX" \
  --start-time $(date -u -d '30 min ago' +%FT%TZ) --end-time $(date -u +%FT%TZ) \
  --period 60 --statistics Sum

aws cloudwatch get-metric-statistics --namespace AWS/ApplicationELB \
  --metric-name HTTPCode_Target_5XX_Count --dimensions Name=LoadBalancer,Value="$ALB_SUFFIX" \
  --start-time $(date -u -d '30 min ago' +%FT%TZ) --end-time $(date -u +%FT%TZ) \
  --period 60 --statistics Sum
```

| Where | Meaning | Action |
| --- | --- | --- |
| `ELB_5XX` only | No healthy targets, or the ALB cannot reach them | [§2.2](#22-unhealthy-alb-targets) |
| `Target_5XX` | The origin is erroring | Step 2 |
| Both | Cascading failure | Treat as [§2.2 Step 3](#22-unhealthy-alb-targets), SEV1 |

### Step 2 — Origin errors

```bash
aws logs start-query --log-group-name /netflix-stream/prod/streaming \
  --start-time $(( $(date +%s) - 1800 )) --end-time $(date +%s) \
  --query-string 'fields @message
                  | filter @logStream like /nginx\/error/
                  | sort @timestamp desc | limit 100'
```

Common causes, in the order they actually occur:

1. **Upstream dependency** — S3 (`502`/`504` from the proxy) or Aurora. Check
   [§3.2 Step 3](#32-elevated-5xx-playback-failing).
2. **Disk full** on the nginx cache path → `df -h /var/cache/nginx`.
3. **Worker exhaustion** → `curl -s localhost:8081/nginx_status`; compare active connections against
   `limit_conn` zones.
4. **A bad config that slipped through** → `nginx -t` on a host; roll back
   ([§2.2 Step 3](#22-unhealthy-alb-targets)).

### Step 3 — Check the data path

```bash
aws rds describe-db-clusters --db-cluster-identifier netflix-stream-prod-aurora \
  --query 'DBClusters[0].{status:Status,members:DBClusterMembers[].{id:DBInstanceIdentifier,writer:IsClusterWriter}}'

aws cloudwatch get-metric-statistics --namespace AWS/RDS \
  --metric-name DatabaseConnections \
  --dimensions Name=DBClusterIdentifier,Value=netflix-stream-prod-aurora \
  --start-time $(date -u -d '30 min ago' +%FT%TZ) --end-time $(date -u +%FT%TZ) \
  --period 60 --statistics Maximum
```

Connection saturation → point read paths at the reader endpoint and check pooling. Writer failover
in progress → [§7.3](#73-aurora-writer-failure).

---

## 3.3 p95 playback latency breach

**Alarm:** `playback_latency_p95` — *"p95 segment latency above 1.5s. Sustained breach causes visible rebuffering. Runbook 3.3."*
**Severity:** SEV2.

Latency is the metric subscribers actually feel before anything returns an error.

### Step 1 — Where is the time going?

```bash
# ALB view: TargetResponseTime p95 and p99.
aws cloudwatch get-metric-statistics --namespace AWS/ApplicationELB \
  --metric-name TargetResponseTime --dimensions Name=LoadBalancer,Value="$ALB_SUFFIX" \
  --start-time $(date -u -d '1 hour ago' +%FT%TZ) --end-time $(date -u +%FT%TZ) \
  --period 300 --extended-statistics p95 p99

# Origin view: cache hit ratio from the JSON access log.
aws logs start-query --log-group-name /netflix-stream/prod/streaming \
  --start-time $(( $(date +%s) - 3600 )) --end-time $(date +%s) \
  --query-string 'fields upstream_cache_status
                  | filter @logStream like /nginx\/access/
                  | stats count(*) as n by upstream_cache_status | sort n desc'
```

| Finding | Cause | Action |
| --- | --- | --- |
| Cache `MISS` ratio has jumped | Cold fleet after a deploy, or a TTL/key change | Wait out the warm-up; if a TTL change caused it, revert. This is the most common cause. |
| CPU also high | Under-provisioned | [§2.1](#21-origin-fleet-cpu-high) |
| p99 ≫ p95 | A few slow hosts | `describe-target-health` + per-host latency; replace the outliers |
| Latency high only on `/manifests/` | Metadata/database path | [§3.2 Step 3](#32-elevated-5xx-playback-failing) |
| Latency high only on `/segments/` | S3 or NAT/endpoint path | Confirm the S3 gateway endpoint is attached to the private route tables |

### Step 2 — Immediate relief

Extend `/segments/` cache TTLs (they are immutable content — this is safe), add capacity if the
classifier says `SURGE`, and only then investigate the root cause.

---

# 4. Content protection and abuse

## 4.1 Forbidden segment surge / content harvesting

**Alarm:** `forbidden_segment_surge` — *"Surge in 403s on content segments — probable playback-token replay or DRM bypass attempt. Runbook 4.1."*
**Severity:** SEV2, SEV1 on confirmed successful exfiltration.

### Step 1 — Identify the actors

```bash
aws logs start-query --log-group-name /netflix-stream/prod/streaming \
  --start-time $(( $(date +%s) - 3600 )) --end-time $(date +%s) \
  --query-string 'fields remote_addr, user_agent, uri, status
                  | filter @logStream like /nginx\/access/
                  | filter status = 403 and uri like /segments/
                  | stats count(*) as n, count_distinct(uri) as assets by remote_addr
                  | sort n desc | limit 25'
```

`assets` is the discriminator that matters: a real viewer requests **many segments of few titles**;
a harvester requests **few segments of many titles**.

### Step 2 — Correlate with the S3 content-access auditor

```bash
aws lambda invoke --function-name netflix-stream-prod-content-access-auditor \
  --payload '{"hours":6}' --cli-binary-format raw-in-base64-out /dev/stdout \
  | jq '{coverage, findings: [.findings[] | {actor, detectors: [.detectors[].type], severity}]}'
```

| Detector | Reading |
| --- | --- |
| `VOLUME` | Bulk download in progress — treat as exfiltration |
| `ENUMERATION` | Catalogue walking — a scraper mapping the library |
| `REQUEST_RATE` | Automation, not a human |
| `ACCESS_DENIED_SPIKE` | Probing with invalid or expired credentials |
| `AFTER_HOURS` | Operator-style access at an operator-unlikely time — consider insider risk |
| `WEAK_TLS` | Non-standard client; also a compliance finding |

**`VOLUME` + `ENUMERATION` on the same actor is the highest-confidence content-theft signature in
this platform.** Escalate to SEV1 and involve content protection / legal.

Always read `coverage.truncated`. If `true`, the run hit its 2 000-object scan ceiling and you are
looking at a partial picture — re-run with a narrower window before drawing conclusions.

### Step 3 — Contain

1. WAF IP set + tightened rate limit ([§1.2 Step 2](#12-platform-under-attack-composite-alarm)).
2. If a specific requester identity is implicated, revoke its credentials
   ([§1.1 Step 5](#11-guardduty-high--critical-finding)) and, for an application role, rotate the
   Aurora secret ([§6.4](#64-rotate-the-aurora-master-secret)).
3. If an instance or pod identity is the requester, that is a compromise —
   [§1.1 Step 4](#11-guardduty-high--critical-finding).

### Step 4 — Quantify the exposure

```bash
# Bytes actually served to the actor, per asset — the number legal will ask for.
aws lambda invoke --function-name netflix-stream-prod-content-access-auditor \
  --payload '{"hours":24}' --cli-binary-format raw-in-base64-out /dev/stdout \
  | jq '.findings[] | select(.actor | contains("<IP or requester>")) | {actor, bytes_served, assets}'
```

Report **only** what the logs support. "We cannot determine X from available logs" is a valid and
far more useful finding than an estimate.

---

## 4.2 Privilege escalation attempts

**Alarm:** `privilege_escalation_attempts` — *"Repeated privilege escalation attempts on the origin fleet. Runbook 4.2 — consider isolating the host."*
**Severity:** SEV2, SEV1 if any attempt succeeded.

### Step 1 — Find the matched events

```bash
aws logs start-query --log-group-name /netflix-stream/prod/streaming \
  --start-time $(( $(date +%s) - 3600 )) --end-time $(date +%s) \
  --query-string 'fields @message
                  | filter @logStream like /audit|secure/
                  | filter @message like /USER_CMD|USER_AUTH|sudo|setuid/
                  | limit 100'

# EKS audit log side.
aws logs start-query --log-group-name /aws/eks/netflix-stream-prod-eks/cluster \
  --start-time $(( $(date +%s) - 3600 )) --end-time $(date +%s) \
  --query-string 'fields @message
                  | filter @message like /escalate|impersonate|cluster-admin|bind/
                  | limit 100'
```

### Step 2 — Answer three questions, in order

1. **Did it succeed?** On the host: `aws ssm start-session --target i-XXXX`, then
   `ausearch -m USER_ROLE_CHANGE,USER_CMD -ts recent`. In the cluster: look for `responseStatus.code`
   `200`/`201` on the matched audit events.
2. **Was it a human or a process?** `auditd` records the parent process. A web-server process
   attempting escalation is a compromise; an operator running a package update is a noisy control.
3. **Is there a matching GuardDuty finding?** [§1.1](#11-guardduty-high--critical-finding). A
   correlated finding upgrades confidence substantially.

### Step 3 — Respond

| Determination | Action |
| --- | --- |
| Succeeded, or the actor was a service process | **Contain the host now** — [§1.1 Step 4](#11-guardduty-high--critical-finding). SEV1. |
| Failed, from a service process | Contain anyway. A web server has no legitimate reason to try. |
| Legitimate operator activity | Document it, and fix the noise: either the operator should be using SSM Run Command, or the metric filter needs a narrower pattern. Do not simply mute the alarm. |
| Kubernetes RBAC escalation attempt | Audit the RoleBindings in the `streaming` namespace; confirm the IRSA role is still the only privileged identity. |

`auditd` runs with an immutable ruleset (`-e 2`), so the rules cannot be altered without a reboot —
which is itself a signal. Check `uptime` when reviewing.

---

## 4.3 VPC flow log reject surge

**Alarm:** `vpc_flow_rejects` — *"Large volume of REJECTed flows — active scanning of the VPC or a misconfigured client. Runbook 4.3."*
**Severity:** SEV3 for external scanning; **SEV1 for internal-source rejects**.

The source address decides everything here.

### Step 1 — Where are the rejects coming from?

```bash
aws logs start-query --log-group-name /aws/vpc/netflix-stream-prod/flow-logs \
  --start-time $(( $(date +%s) - 3600 )) --end-time $(date +%s) \
  --query-string 'fields srcAddr, dstAddr, dstPort, action
                  | filter action = "REJECT"
                  | stats count(*) as n by srcAddr, dstPort
                  | sort n desc | limit 30'
```

| Source | Meaning | Action |
| --- | --- | --- |
| Internet, many ports on one target | Port scan | Block the source ([§1.2 Step 2c/2e](#12-platform-under-attack-composite-alarm)). Expected background noise at low volume. |
| Internet, port 22 specifically | Scanning for SSH | Confirms the controls are working — there is no listener. Block and move on. |
| **`10.40.x.x` → `10.40.x.x`** | **Lateral movement or a real misconfiguration** | Step 2 — SEV1 until proven otherwise |
| `10.40.96–128.x` (isolated tier) as **source** | The database tier is initiating connections. It should never do this. | Step 2 — SEV1 |
| One internal source, one destination port, steady rate | Almost always a misconfigured client or a stale service discovery entry | Step 3 |

### Step 2 — Internal-source rejects

```bash
# Which instance is that private IP?
aws ec2 describe-instances --filters "Name=private-ip-address,Values=10.40.55.23" \
  --query 'Reservations[0].Instances[0].{id:InstanceId,role:Tags[?Key==`Role`].Value|[0],
                                        sgs:SecurityGroups[].GroupId}'
```

An instance probing addresses or ports it has no business touching is a compromise indicator.
Contain it — [§1.1 Step 4](#11-guardduty-high--critical-finding) — and check GuardDuty for a
correlated finding.

### Step 3 — Misconfiguration

Identify the intended flow and decide honestly whether it *should* be allowed. If yes, add the rule
**in Terraform** (`security_groups.tf`), scoped by SG reference, never by CIDR between tiers. If no,
fix the client. Resist the reflex to widen a security group to make an alarm quiet — that is exactly
the failure mode this platform's third business impact is about.

---

# 5. Automation health

## 5.1 Responder Lambda errors

**Alarm:** `responder_lambda_errors` — *"The automated GuardDuty responder is erroring — auto-blocking is degraded. Runbook 5.1."*
**Severity:** SEV2. Detection still works; **automated response does not**. Until this is fixed,
every section above must be executed manually.

### Step 1 — Which function, and what error?

```bash
for FN in guardduty-processor traffic-monitor content-access-auditor threat-response; do
  echo "=== $FN ==="
  aws logs filter-log-events \
    --log-group-name "/aws/lambda/netflix-stream-prod-$FN" \
    --start-time $(( ($(date +%s) - 3600) * 1000 )) \
    --filter-pattern '?ERROR ?Task timed out ?Traceback' \
    --query 'events[].message' --output text | tail -20
done
```

### Step 2 — Common causes

| Symptom | Cause | Fix |
| --- | --- | --- |
| `AccessDenied` on `ec2:CreateNetworkAclEntry` | IAM policy drift | `terraform apply` — the policy is declarative and will be restored |
| `NetworkAclEntryAlreadyExists` | Benign race between concurrent invocations | Already handled; if it is fatal, the deployed code is stale — redeploy |
| `Task timed out` | VPC-attached function waiting on a missing VPC endpoint or NAT route | Verify the interface endpoints and the private route tables |
| `ThrottlingException` | Finding storm | Expect it during an attack; the DLQ preserves the events |
| `KeyError` / `TypeError` in a handler | An unexpected finding shape | Reproduce offline with the module's self-test, fix, redeploy |
| No logs at all | The function is not being invoked | Step 4 |

### Step 3 — Drain the dead-letter queue

Failed events are preserved, not lost. That is the whole point of the DLQ.

```bash
DLQ=$(aws sqs get-queue-url --queue-name netflix-stream-prod-responder-dlq --query QueueUrl --output text)
aws sqs get-queue-attributes --queue-url "$DLQ" \
  --attribute-names ApproximateNumberOfMessages

# Inspect without consuming destructively.
aws sqs receive-message --queue-url "$DLQ" --max-number-of-messages 10 \
  --visibility-timeout 30 --query 'Messages[].Body'
```

Once the function is fixed, replay each message body as a direct Lambda payload, then delete it from
the queue.

### Step 4 — Verify the trigger path

```bash
aws events list-rules --name-prefix netflix-stream-prod --query 'Rules[].{n:Name,state:State}'
aws events list-targets-by-rule --rule netflix-stream-prod-guardduty-auto-block \
  --query 'Targets[].{id:Id,arn:Arn}'
aws lambda get-policy --function-name netflix-stream-prod-guardduty-processor \
  --query 'Policy' --output text | jq '.Statement[].Principal'
```

A disabled rule or a missing resource-based policy is the usual answer after a partial apply.

### Step 5 — Reproduce offline before redeploying

Every module ships a self-test that runs with no AWS credentials:

```bash
python3 python/guardduty_processor.py
python3 python/traffic_monitor.py
python3 python/content_access_auditor.py
python3 python/threat_response.py --help
```

Fix, re-run the self-test, then `terraform apply` to redeploy the packaged function.

### Step 6 — Announce the degradation

Tell the on-call rotation explicitly that automated blocking is offline and that
[§1.1 Step 3](#11-guardduty-high--critical-finding) must be done by hand. Silent automation failure
is worse than no automation, because everyone assumes they are covered.

---

# 6. Standard procedures

## 6.1 Get a shell on an origin instance (no SSH exists)

```bash
aws ssm start-session --target i-XXXX
# Non-interactive equivalent, fleet-wide:
aws ssm send-command --document-name AWS-RunShellScript \
  --targets "Key=tag:Project,Values=netflix-stream" \
  --parameters 'commands=["systemctl is-active nginx","nginx -t"]' \
  --query 'Command.CommandId' --output text
```

## 6.2 Rolling configuration change to the origin fleet

```bash
cd ansible
export ANSIBLE_SSM_BUCKET=$(cd ../terraform && terraform output -raw logs_bucket)
export TARGET_GROUP_ARN=$(cd ../terraform && terraform output -raw target_group_arn)

ansible-inventory --graph
ansible-playbook playbooks/streaming_server.yml --check --diff    # always dry-run first
ansible-playbook playbooks/streaming_server.yml
```

`serial: 25%` with `max_fail_percentage: 0`; each batch is deregistered from the ALB, configured,
re-registered, and waited on until `healthy`. `nginx -t` validation runs before any config file is
installed, so a bad template fails the task rather than the fleet.

## 6.3 Re-run security hardening

```bash
ansible-playbook playbooks/security_hardening.yml --check --diff
ansible-playbook playbooks/security_hardening.yml
```

Captures posture before and after, asserts the expected end state, and emits a
`HardeningRunCompleted` metric. Idempotent — a no-change run is the expected steady state and is
itself the compliance evidence.

## 6.4 Rotate the Aurora master secret

```bash
SECRET=$(cd terraform && terraform output -raw aurora_secret_arn)
aws secretsmanager get-secret-value --secret-id "$SECRET" --query 'VersionIdsToStages'
aws secretsmanager rotate-secret --secret-id "$SECRET"     # requires a rotation Lambda
```

If no rotation Lambda is attached yet (see the architecture roadmap), rotate manually: update the
master password on the cluster, then `put-secret-value`, then restart consumers. Do this in a
maintenance window — it interrupts connections.

## 6.5 Release a quarantined instance

Only after the investigation is closed and the write-up is filed.

```bash
ORIG=$(aws ec2 describe-instances --instance-ids i-XXXX \
  --query 'Reservations[0].Instances[0].Tags[?Key==`OriginalSecurityGroups`].Value|[0]' --output text)
aws ec2 modify-instance-attribute --instance-id i-XXXX --groups ${ORIG//,/ }
aws ec2 delete-tags --resources i-XXXX --tags Key=SecurityStatus
aws iam delete-role-policy --role-name <ROLE> --policy-name AWSRevokeOlderSessions
```

**Preferred alternative: don't.** Terminate the instance and let the ASG build a clean one from the
launch template. Forensic snapshots preserve the evidence, and a rebuilt host carries no residual
doubt. Restore a quarantined host only when it holds state you genuinely cannot reproduce.

## 6.6 Emergency out-of-band changes, and how to repay them

Permitted during a SEV1/SEV2, each of which **must** be reconciled into Terraform the same day:

| Change | Command family | Reconcile in |
| --- | --- | --- |
| NACL deny, rules 1–99 only | `ec2 create-network-acl-entry` | `vpc.tf` (or leave to automation) |
| WAF IP-set addition | `wafv2 update-ip-set` | Managed set — no drift; still record it |
| Raise ASG `max_size` | `autoscaling update-auto-scaling-group` | `variables.tf` / tfvars |
| Execute a scaling policy | `autoscaling execute-policy` | No drift |
| Quarantine an instance | `ec2 modify-instance-attribute` | No drift (tags record the original) |

Everything else — security group rules, IAM policies, listener changes — goes through a PR even
during an incident. Those are precisely the changes that become permanent holes.

## 6.7 Prove the posture is intact

```bash
cd terraform
terraform output -json verification_commands | jq -r 'to_entries[] | "### \(.key)\n\(.value)\n"'
```

Run these after any incident and on a monthly cadence. `no_ssh_ingress_anywhere` returning anything
other than an empty list, or `quarantine_sg_is_empty` showing rules, means a control has regressed.

---

# 7. Disaster recovery

## 7.1 Single instance loss

No action required. The ALB ejects the target within ~30 seconds and the ASG replaces it. Expect a
brief cache-hit-ratio dip on the replacement ([§3.3](#33-p95-playback-latency-breach)).

## 7.2 Availability Zone impairment

Expected loss: ~1/3 of origin and node capacity. The design already accounts for this — per-AZ NAT
gateways mean the surviving AZs keep their egress path.

```bash
aws elbv2 describe-target-health --target-group-arn "$TG_ARN" \
  --query 'TargetHealthDescriptions[].{az:Target.AvailabilityZone,state:TargetHealth.State}' \
  | jq 'group_by(.az) | map({az: .[0].az, states: map(.state) | group_by(.) | map({(.[0]): length}) | add})'
```

1. Confirm the ALB has stopped routing to the impaired AZ (it should, automatically).
2. Scale the remaining AZs to cover the gap:
   `aws autoscaling execute-policy --auto-scaling-group-name "$ASG" --policy-name netflix-stream-prod-emergency-scale-out`
3. If the Aurora writer was in that AZ, failover is automatic — confirm with
   [§7.3](#73-aurora-writer-failure).
4. Do **not** remove the subnet from the ASG. When the AZ recovers you want capacity to return
   automatically, and a Terraform change made under pressure is a change you will forget.

## 7.3 Aurora writer failure

```bash
aws rds describe-db-clusters --db-cluster-identifier netflix-stream-prod-aurora \
  --query 'DBClusters[0].{status:Status,
                          members:DBClusterMembers[].{id:DBInstanceIdentifier,
                                                     writer:IsClusterWriter,
                                                     status:DBClusterParameterGroupStatus}}'
aws rds describe-events --source-identifier netflix-stream-prod-aurora \
  --source-type db-cluster --duration 60
```

A reader is promoted automatically, typically in under a minute; the writer endpoint follows, so
applications reconnect without a config change. Verify afterwards that reader count is back to
`var.aurora_reader_count` and that the promoted instance is in the AZ you expect.

Manual failover (planned, or if automatic promotion stalls):

```bash
aws rds failover-db-cluster --db-cluster-identifier netflix-stream-prod-aurora \
  --target-db-instance-identifier netflix-stream-prod-aurora-1
```

## 7.4 Point-in-time restore

```bash
aws rds restore-db-cluster-to-point-in-time \
  --source-db-cluster-identifier netflix-stream-prod-aurora \
  --db-cluster-identifier netflix-stream-prod-aurora-restore \
  --restore-to-time 2026-07-29T12:00:00Z \
  --db-subnet-group-name netflix-stream-prod-aurora \
  --vpc-security-group-ids <AURORA_SG_ID>
```

Restore **alongside** the live cluster and validate before repointing anything. Never restore over a
running cluster during an incident.

## 7.5 Content bucket object recovery

Versioning is enabled, so deletions are recoverable.

```bash
aws s3api list-object-versions --bucket <CONTENT_BUCKET> --prefix 'titles/<id>/' \
  --query '{versions:Versions[].{k:Key,v:VersionId,t:LastModified},
            markers:DeleteMarkers[].{k:Key,v:VersionId}}'

# Undelete by removing the delete marker.
aws s3api delete-object --bucket <CONTENT_BUCKET> --key '<KEY>' --version-id '<DELETE_MARKER_ID>'
```

## 7.6 Region loss

**Out of scope for the current build — state this honestly in any DR review.** The platform is
single-region. The roadmap in [`architecture.md` §13](architecture.md#13-known-limitations-and-roadmap)
covers the Aurora global database, S3 cross-region replication, and Route 53 failover work required
to change that answer.

---

# 8. Planned maintenance

## 8.1 Terraform change

```bash
cd terraform
terraform fmt -check -recursive
terraform validate
terraform plan -out=tfplan          # read every line touching SGs, IAM, or NACLs
terraform apply tfplan
terraform output -json verification_commands | jq -r '.[]'   # re-prove the posture
```

Never `apply` without reading the plan. In this repo the plan is the security review.

## 8.2 EKS version upgrade

1. Read the AWS upgrade notes for removed APIs.
2. Upgrade the control plane (`eks_cluster_version`), then the addons, then the node group — in that
   order, one minor version at a time.
3. `PodDisruptionBudget: minAvailable 67%` keeps playback capacity through node rotation; watch
   `kubectl get pods -n streaming -w` during the roll.
4. Re-apply the manifests and confirm the NetworkPolicies survived:
   `kubectl -n streaming describe networkpolicy`.

## 8.3 AMI / patch cycle

The hardening role applies security-only updates. For a base-AMI refresh: update the AMI in the
launch template via Terraform, then let ASG instance refresh roll the fleet gradually. Do not do
this within 48 hours of a scheduled premiere — a cold cache during a surge is a self-inflicted
[§3.3](#33-p95-playback-latency-breach).

## 8.4 Pre-event readiness check (run 24 hours before a premiere)

```bash
cd terraform
terraform output -json verification_commands | jq -r 'to_entries[] | "\(.key): \(.value)"'

# Headroom: is there room between desired and max?
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].{desired:DesiredCapacity,max:MaxSize}'

# Are all targets healthy in all three AZs?
aws elbv2 describe-target-health --target-group-arn "$TG_ARN" \
  --query 'TargetHealthDescriptions[].{az:Target.AvailabilityZone,state:TargetHealth.State}'

# Is the classifier reporting HEALTHY from a clean baseline?
aws lambda invoke --function-name netflix-stream-prod-traffic-monitor \
  --payload '{}' --cli-binary-format raw-in-base64-out /dev/stdout | jq '.state'

# No alarms already in ALARM?
aws cloudwatch describe-alarms --alarm-name-prefix netflix-stream-prod \
  --state-value ALARM --query 'MetricAlarms[].AlarmName'
```

Also confirm: SNS subscriptions are confirmed (an unconfirmed e-mail subscription is a silent pager),
the on-call rotation is staffed, and `enable_automated_containment` is set the way you intend it to
be **for that event** — a premiere is the worst possible time for a false-positive quarantine.

---

# 9. Post-incident

Within 48 hours, produce a write-up containing:

1. **Timeline** in UTC — detection, acknowledgement, containment, resolution. Pull it from
   CloudWatch alarm history and the Lambda logs rather than from memory.
2. **Subscriber impact** — failed playback starts, rebuffering, affected regions. Numbers, from
   metrics.
3. **What the automation did and did not do.** If a responder failed, that is a finding in its own
   right ([§5.1](#51-responder-lambda-errors)).
4. **Every out-of-band change**, with the reconciliation PR link ([§6.6](#66-emergency-out-of-band-changes-and-how-to-repay-them)).
5. **Detection gap analysis** — was there an earlier signal nobody was alarming on? That is usually
   the most valuable output of the whole exercise.
6. **Action items** with owners and dates. Prefer changes to this repo (a new metric filter, a
   tightened policy, an added runbook step) over process promises.
7. **Runbook corrections.** If a step in this document was wrong, unclear, or missing, fix it in the
   same PR while the memory is fresh. A runbook that is not edited after an incident is a runbook
   nobody used.

---

**Related:** [`../README.md`](../README.md) — deployment and the security control matrix ·
[`architecture.md`](architecture.md) — topology, detection pipeline, failure domains and roadmap.
