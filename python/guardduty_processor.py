"""
guardduty_processor.py
======================

Automated GuardDuty finding responder for the Netflix-Inspired Secure Streaming
platform.

Trigger
-------
EventBridge rule ``<prefix>-guardduty-auto-block`` (see terraform/guardduty.tf)
delivers GuardDuty findings with severity >= 5.0 whose type indicates a
network-borne threat against EC2. The same handler also accepts findings
wrapped in an SNS notification, so the function can be re-pointed at an SNS
topic without a code change.

What it does
------------
1. Normalises the incoming event (EventBridge *or* SNS envelope) into a list of
   GuardDuty finding dicts.
2. Extracts every candidate attacker IPv4 address from the finding's action
   block (``awsApiCallAction``, ``networkConnectionAction``,
   ``portProbeAction``, ``kubernetesApiCallAction``).
3. Refuses to block anything that would be self-inflicted damage: private/
   loopback/link-local space, the platform's own VPC CIDR, and an explicit
   never-block allowlist.
4. Inserts a stateless ``DENY`` entry for the /32 into the private-tier network
   ACL, in the reserved rule-number window 1-99, ahead of the ALLOW rules that
   Terraform manages at 100+.
5. Publishes an enriched, human-readable alert to SNS and (optionally) Slack.

Why NACLs and not security groups
---------------------------------
Security groups are allow-only — they cannot express "deny this IP". NACLs are
stateless and support explicit DENY, which makes them the correct enforcement
point for reactive IP blocking. The trade-off is a hard cap of 20 rules per
NACL by default (raisable to 40), which is why the module evicts the oldest
auto-block entry when the window is full.

Safety
------
* ``DRY_RUN=true`` logs every decision and calls no mutating API. Terraform
  sets this to ``true`` in every non-prod environment.
* Idempotent: an IP already blocked is detected and skipped.
* Every action, including refusals, is logged with the finding ID so the audit
  trail explains exactly why an IP was or was not blocked.

Environment
-----------
NACL_ID            (required) private-tier network ACL id
SNS_TOPIC_ARN      (required) topic for enriched alerts
VPC_CIDR           (required) never-block guard for our own address space
MIN_RULE_NUMBER    default "1"
MAX_RULE_NUMBER    default "99"
NEVER_BLOCK_CIDRS  optional comma-separated extra allowlist
SLACK_WEBHOOK_URL  optional
DRY_RUN            "true" | "false"
LOG_LEVEL          default "INFO"
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Iterable

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logger = logging.getLogger()
logger.setLevel(LOG_LEVEL)

NACL_ID = os.environ.get("NACL_ID", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
VPC_CIDR = os.environ.get("VPC_CIDR", "")
MIN_RULE_NUMBER = int(os.environ.get("MIN_RULE_NUMBER", "1"))
MAX_RULE_NUMBER = int(os.environ.get("MAX_RULE_NUMBER", "99"))
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"

# Severity buckets used by GuardDuty.
SEVERITY_LABELS = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.0, "LOW"),
)

# Addresses that must never be blocked, whatever GuardDuty says. Blocking any
# of these would cause an outage rather than prevent one.
BASE_NEVER_BLOCK = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",  # link-local / IMDS
    "100.64.0.0/10",  # carrier-grade NAT
]

# RFC 5737 ranges reserved for documentation and examples. Python's
# ``is_private`` already covers them, but calling them out explicitly stops a
# reviewer wondering why the sample finding below is never blocked.
DOCUMENTATION_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

# Retry aggressively but bounded: this function runs during an active incident,
# so a transient throttle must not cause the block to be lost.
_BOTO_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=5,
    read_timeout=15,
)

class _LazyClient:
    """
    Defer boto3 client construction until the first API call.

    Creating clients at import time is the usual Lambda pattern (it keeps the
    connection pool warm across invocations), but it also means the module
    cannot be imported without a region and credentials -- which breaks unit
    tests, linting in CI, and the offline self-test at the bottom of this file.
    This proxy keeps the warm-start benefit while making import side-effect
    free: the client is built once, on first attribute access, and cached.
    """

    def __init__(self, service_name: str) -> None:
        self._service_name = service_name
        self._client = None

    def __getattr__(self, item):
        if self._client is None:
            self._client = boto3.client(self._service_name, config=_BOTO_CONFIG)
        return getattr(self._client, item)


ec2 = _LazyClient("ec2")
sns = _LazyClient("sns")


# ---------------------------------------------------------------------------
# Event normalisation
# ---------------------------------------------------------------------------


def _extract_findings(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Return GuardDuty finding dicts from an EventBridge or SNS event.

    EventBridge delivers the finding at ``event["detail"]``. SNS wraps the whole
    EventBridge event (as a JSON string) inside ``Records[].Sns.Message``.
    Supporting both means the wiring can change without redeploying code.
    """
    findings: list[dict[str, Any]] = []

    # SNS envelope
    if "Records" in event:
        for record in event.get("Records", []):
            raw = record.get("Sns", {}).get("Message", "")
            if not raw:
                continue
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                logger.warning("Skipping SNS record with non-JSON message body")
                continue
            # The message may itself be an EventBridge event or a bare finding.
            findings.append(payload.get("detail", payload))
        return [f for f in findings if f]

    # EventBridge
    if "detail" in event:
        return [event["detail"]]

    # Direct invocation (manual test / step function)
    if "type" in event and "severity" in event:
        return [event]

    logger.warning("Unrecognised event shape; no findings extracted")
    return []


def _severity_label(severity: float) -> str:
    for threshold, label in SEVERITY_LABELS:
        if severity >= threshold:
            return label
    return "LOW"


# ---------------------------------------------------------------------------
# IP extraction
# ---------------------------------------------------------------------------


def _remote_ip_from_action(action: dict[str, Any]) -> list[str]:
    """Pull remote IPv4 addresses out of a GuardDuty ``service.action`` block.

    GuardDuty nests the attacker address differently per action type, so each
    shape is handled explicitly rather than by a recursive key search — a
    recursive search would also pick up *our own* ``localIpDetails``, and we
    would end up blocking our own instances.
    """
    candidates: list[str] = []

    def _remote(details: dict[str, Any]) -> None:
        ip = (details or {}).get("ipAddressV4")
        if ip:
            candidates.append(ip)

    action_type = action.get("actionType", "")

    if action_type == "NETWORK_CONNECTION" or "networkConnectionAction" in action:
        block = action.get("networkConnectionAction", {})
        _remote(block.get("remoteIpDetails", {}))

    if action_type == "AWS_API_CALL" or "awsApiCallAction" in action:
        block = action.get("awsApiCallAction", {})
        _remote(block.get("remoteIpDetails", {}))

    if action_type == "PORT_PROBE" or "portProbeAction" in action:
        block = action.get("portProbeAction", {})
        for detail in block.get("portProbeDetails", []) or []:
            _remote(detail.get("remoteIpDetails", {}))

    if action_type == "KUBERNETES_API_CALL" or "kubernetesApiCallAction" in action:
        block = action.get("kubernetesApiCallAction", {})
        _remote(block.get("remoteIpDetails", {}))

    if action_type == "RDS_LOGIN_ATTEMPT" or "rdsLoginAttemptAction" in action:
        block = action.get("rdsLoginAttemptAction", {})
        _remote(block.get("remoteIpDetails", {}))

    # De-duplicate while preserving order.
    seen: set[str] = set()
    ordered: list[str] = []
    for ip in candidates:
        if ip not in seen:
            seen.add(ip)
            ordered.append(ip)
    return ordered


def _never_block_networks() -> list[ipaddress.IPv4Network]:
    """Build the never-block list from the base set + VPC CIDR + env override."""
    cidrs = list(BASE_NEVER_BLOCK)

    if VPC_CIDR:
        cidrs.append(VPC_CIDR)

    extra = os.environ.get("NEVER_BLOCK_CIDRS", "")
    cidrs.extend(c.strip() for c in extra.split(",") if c.strip())

    networks: list[ipaddress.IPv4Network] = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.IPv4Network(cidr, strict=False))
        except ValueError:
            logger.warning("Ignoring malformed never-block CIDR: %s", cidr)
    return networks


def is_blockable(ip: str) -> tuple[bool, str]:
    """Decide whether ``ip`` is a safe and sensible thing to block."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False, f"not a valid IPv4 address: {ip!r}"

    # Order matters only for the quality of the reason string, which lands in
    # the SNS alert and the audit log. A responder reading "link-local" learns
    # something; "private address space" for 169.254.169.254 teaches nothing.
    if addr.is_loopback:
        return False, "loopback address"
    if addr.is_link_local:
        return False, "link-local address (IMDS / ECS task metadata)"
    if addr.is_multicast:
        return False, "multicast address"
    if addr.is_unspecified:
        return False, "unspecified address"
    for network in DOCUMENTATION_NETWORKS:
        if addr in network:
            return False, f"RFC 5737 documentation range {network} (test data)"
    if addr.is_private:
        return False, "private address space"
    if addr.is_reserved:
        return False, "reserved address"
    if not addr.is_global:
        return False, "not a globally routable address"

    for network in _never_block_networks():
        if addr in network:
            return False, f"matches never-block network {network}"

    return True, "eligible for blocking"


# ---------------------------------------------------------------------------
# NACL manipulation
# ---------------------------------------------------------------------------


def _describe_nacl(nacl_id: str) -> dict[str, Any]:
    response = ec2.describe_network_acls(NetworkAclIds=[nacl_id])
    acls = response.get("NetworkAcls", [])
    if not acls:
        raise RuntimeError(f"Network ACL {nacl_id} not found")
    return acls[0]


def _auto_block_entries(nacl: dict[str, Any]) -> list[dict[str, Any]]:
    """Return ingress DENY entries inside the reserved auto-block window."""
    return [
        entry
        for entry in nacl.get("Entries", [])
        if not entry.get("Egress", True)
        and MIN_RULE_NUMBER <= entry.get("RuleNumber", 0) <= MAX_RULE_NUMBER
    ]


def _next_rule_number(entries: Iterable[dict[str, Any]]) -> int | None:
    """Lowest free rule number in the reserved window, or None if full."""
    used = {entry["RuleNumber"] for entry in entries}
    for number in range(MIN_RULE_NUMBER, MAX_RULE_NUMBER + 1):
        if number not in used:
            return number
    return None


def block_ip(ip: str, nacl_id: str) -> dict[str, Any]:
    """Insert a DENY entry for ``ip/32`` into the private-tier NACL.

    Returns a result dict describing what happened. Never raises for the
    "already blocked" or "window full" cases — those are normal operational
    outcomes that the caller reports rather than errors.
    """
    cidr = f"{ip}/32"
    nacl = _describe_nacl(nacl_id)
    existing = _auto_block_entries(nacl)

    # Idempotency: GuardDuty re-publishes the same finding as it accumulates
    # evidence, so the same IP arrives many times.
    for entry in existing:
        if entry.get("CidrBlock") == cidr and entry.get("RuleAction") == "deny":
            logger.info("IP %s already blocked at rule %s", ip, entry["RuleNumber"])
            return {
                "ip": ip,
                "status": "already_blocked",
                "rule_number": entry["RuleNumber"],
            }

    rule_number = _next_rule_number(existing)

    if rule_number is None:
        # Window exhausted. Evict the highest-numbered (oldest-priority) entry
        # so the newest, most relevant threat is still enforced. In a real
        # deployment this is where you would also raise the NACL rule quota or
        # promote the offender to the WAF IP set / AWS Network Firewall.
        oldest = max(existing, key=lambda e: e["RuleNumber"])
        logger.warning(
            "Auto-block window %s-%s is full; evicting rule %s (%s) to make room",
            MIN_RULE_NUMBER,
            MAX_RULE_NUMBER,
            oldest["RuleNumber"],
            oldest.get("CidrBlock"),
        )
        if not DRY_RUN:
            ec2.delete_network_acl_entry(
                NetworkAclId=nacl_id,
                RuleNumber=oldest["RuleNumber"],
                Egress=False,
            )
        rule_number = oldest["RuleNumber"]

    if DRY_RUN:
        logger.info(
            "[DRY_RUN] would create DENY entry rule=%s cidr=%s on %s",
            rule_number,
            cidr,
            nacl_id,
        )
        return {"ip": ip, "status": "dry_run", "rule_number": rule_number}

    try:
        ec2.create_network_acl_entry(
            NetworkAclId=nacl_id,
            RuleNumber=rule_number,
            Protocol="-1",  # all protocols
            RuleAction="deny",
            Egress=False,
            CidrBlock=cidr,
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NetworkAclEntryAlreadyExists":
            # Lost a race with a concurrent invocation — the desired state is
            # already in place, so this is a success.
            logger.info("Rule %s already exists (concurrent invocation)", rule_number)
            return {"ip": ip, "status": "already_blocked", "rule_number": rule_number}
        logger.error("Failed to block %s: %s", ip, exc)
        raise

    logger.info("Blocked %s at NACL %s rule %s", cidr, nacl_id, rule_number)
    return {"ip": ip, "status": "blocked", "rule_number": rule_number}


# ---------------------------------------------------------------------------
# Notification
# ---------------------------------------------------------------------------


def _build_alert(finding: dict[str, Any], results: list[dict[str, Any]]) -> str:
    severity = float(finding.get("severity", 0) or 0)
    label = _severity_label(severity)
    region = finding.get("region", os.environ.get("AWS_REGION", "us-east-1"))
    finding_id = finding.get("id", "unknown")

    blocked = [r for r in results if r["status"] in ("blocked", "dry_run")]
    skipped = [r for r in results if r["status"] == "skipped"]

    lines = [
        f"AUTOMATED THREAT RESPONSE — GuardDuty {label} ({severity})",
        "",
        f"Finding type : {finding.get('type', 'unknown')}",
        f"Title        : {finding.get('title', 'n/a')}",
        f"Description  : {finding.get('description', 'n/a')}",
        f"Account      : {finding.get('accountId', 'n/a')}   Region: {region}",
        f"Finding ID   : {finding_id}",
        f"Mode         : {'DRY RUN (no changes made)' if DRY_RUN else 'ENFORCING'}",
        "",
    ]

    resource = finding.get("resource", {})
    instance = resource.get("instanceDetails", {})
    if instance:
        lines.append(f"Affected instance : {instance.get('instanceId', 'n/a')}")
        lines.append(f"Instance type     : {instance.get('instanceType', 'n/a')}")
        lines.append("")

    if blocked:
        lines.append("Actions taken:")
        for result in blocked:
            verb = "WOULD BLOCK" if result["status"] == "dry_run" else "BLOCKED"
            lines.append(
                f"  - {verb} {result['ip']}/32 -> NACL {NACL_ID} "
                f"rule {result['rule_number']}"
            )
    else:
        lines.append("Actions taken: none (no blockable public IP in this finding)")

    if skipped:
        lines.append("")
        lines.append("Skipped addresses:")
        for result in skipped:
            lines.append(f"  - {result['ip']}: {result.get('reason', 'n/a')}")

    lines += [
        "",
        f"Console : https://console.aws.amazon.com/guardduty/home?region={region}"
        f"#/findings?search=id%3D{finding_id}",
        "Runbook : docs/runbook.md -> section 1.1 (GuardDuty HIGH/CRITICAL finding)",
        "",
        "Next steps: confirm the block is correct, then decide whether the "
        "affected instance needs full isolation (python/threat_response.py).",
    ]

    return "\n".join(lines)


def _publish_sns(subject: str, message: str) -> None:
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN unset; skipping SNS publish")
        return
    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            # SNS truncates subjects at 100 characters.
            Subject=subject[:100],
            Message=message,
        )
    except ClientError as exc:
        # A failed notification must never mask a successful block.
        logger.error("SNS publish failed: %s", exc)


def _post_slack(message: str) -> None:
    if not SLACK_WEBHOOK_URL:
        return

    payload = json.dumps({"text": f"```{message}```"}).encode("utf-8")
    request = urllib.request.Request(
        SLACK_WEBHOOK_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status >= 300:
                logger.error("Slack webhook returned HTTP %s", response.status)
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.error("Slack notification failed: %s", exc)


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def process_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one finding and block every eligible attacker IP in it."""
    finding_id = finding.get("id", "unknown")
    finding_type = finding.get("type", "unknown")
    severity = float(finding.get("severity", 0) or 0)

    logger.info(
        "Processing finding id=%s type=%s severity=%s (%s)",
        finding_id,
        finding_type,
        severity,
        _severity_label(severity),
    )

    action = finding.get("service", {}).get("action", {})
    candidate_ips = _remote_ip_from_action(action)

    if not candidate_ips:
        logger.info("Finding %s carries no remote IP; nothing to block", finding_id)

    results: list[dict[str, Any]] = []

    for ip in candidate_ips:
        allowed, reason = is_blockable(ip)
        if not allowed:
            logger.info("Refusing to block %s: %s", ip, reason)
            results.append({"ip": ip, "status": "skipped", "reason": reason})
            continue

        try:
            results.append(block_ip(ip, NACL_ID))
        except (ClientError, RuntimeError) as exc:
            logger.exception("Blocking %s failed", ip)
            results.append({"ip": ip, "status": "error", "reason": str(exc)})

    subject = (
        f"[{_severity_label(severity)}] GuardDuty auto-response: {finding_type}"
    )
    message = _build_alert(finding, results)
    _publish_sns(subject, message)
    _post_slack(message)

    return {
        "finding_id": finding_id,
        "finding_type": finding_type,
        "severity": severity,
        "severity_label": _severity_label(severity),
        "results": results,
    }


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """Lambda entry point."""
    logger.debug("Raw event: %s", json.dumps(event, default=str)[:4000])

    if not NACL_ID:
        raise RuntimeError("NACL_ID environment variable is required")

    findings = _extract_findings(event)

    if not findings:
        return {
            "statusCode": 400,
            "body": {"message": "no GuardDuty findings present in event"},
        }

    processed = [process_finding(finding) for finding in findings]

    blocked_count = sum(
        1
        for entry in processed
        for result in entry["results"]
        if result["status"] == "blocked"
    )

    summary = {
        "statusCode": 200,
        "body": {
            "processed_at": datetime.now(timezone.utc).isoformat(),
            "dry_run": DRY_RUN,
            "findings_processed": len(processed),
            "ips_blocked": blocked_count,
            "details": processed,
        },
    }

    logger.info(
        "Completed: %s finding(s), %s IP(s) blocked (dry_run=%s)",
        len(processed),
        blocked_count,
        DRY_RUN,
    )
    return summary


# ---------------------------------------------------------------------------
# Local smoke test
#
#   DRY_RUN=true NACL_ID=acl-123 VPC_CIDR=10.40.0.0/16 python guardduty_processor.py
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=LOG_LEVEL)

    SAMPLE_EVENT = {
        "detail": {
            "id": "sample-finding-0001",
            "type": "UnauthorizedAccess:EC2/SSHBruteForce",
            "severity": 8.0,
            "accountId": "123456789012",
            "region": "us-east-1",
            "title": "203.0.113.45 is performing SSH brute force attacks",
            "description": (
                "203.0.113.45 is performing SSH brute force attacks against "
                "i-0abc123def4567890."
            ),
            "resource": {
                "resourceType": "Instance",
                "instanceDetails": {
                    "instanceId": "i-0abc123def4567890",
                    "instanceType": "c6i.xlarge",
                },
            },
            "service": {
                "action": {
                    "actionType": "NETWORK_CONNECTION",
                    "networkConnectionAction": {
                        "connectionDirection": "INBOUND",
                        "remoteIpDetails": {
                            "ipAddressV4": "203.0.113.45",
                            "country": {"countryName": "Unknown"},
                        },
                        "localPortDetails": {"port": 22},
                    },
                }
            },
        }
    }

    # Exercise the pure decision logic without any AWS calls. The sample
    # finding uses an RFC 5737 documentation address, so it is deliberately
    # *not* blockable -- 45.33.32.156 stands in for a real attacker.
    print("is_blockable() decisions")
    print("-" * 70)
    for test_ip in (
        "45.33.32.156",
        "203.0.113.45",
        "10.40.1.5",
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "not-an-ip",
    ):
        allowed, reason = is_blockable(test_ip)
        print(f"  {test_ip:<20} {'BLOCK' if allowed else 'SKIP ':<6} {reason}")

    assert is_blockable("45.33.32.156")[0] is True
    assert is_blockable("10.40.1.5")[0] is False
    assert is_blockable("169.254.169.254")[1].startswith("link-local")

    # Envelope parsing: EventBridge shape.
    findings = _extract_findings(SAMPLE_EVENT)
    assert len(findings) == 1, findings
    print("\nParsed finding")
    print("-" * 70)
    print(f"  type      : {findings[0]['type']}")
    print(f"  severity  : {findings[0]['severity']}")
    action = (findings[0].get("service") or {}).get("action") or {}
    remote_ips = _remote_ip_from_action(action)
    assert remote_ips == ["203.0.113.45"], remote_ips
    print(f"  remote ip : {remote_ips}")

    # Envelope parsing: SNS-wrapped shape must yield the same finding.
    sns_event = {
        "Records": [{"Sns": {"Message": json.dumps(SAMPLE_EVENT["detail"])}}]
    }
    assert _extract_findings(sns_event)[0]["type"] == findings[0]["type"]
    print("\nBoth EventBridge and SNS envelopes parsed identically.")
    print("Self-test passed.")
