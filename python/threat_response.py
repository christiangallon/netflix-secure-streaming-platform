#!/usr/bin/env python3
"""
threat_response.py
==================

Automated host containment ("quarantine") for the Netflix-inspired secure
streaming platform.

When GuardDuty (or a human responder) determines that a streaming origin
instance is compromised -- cryptomining, C2 beaconing, credential
exfiltration via IMDS, unexpected outbound DNS tunnelling -- the single most
valuable thing automation can do is *stop the bleeding within seconds* while
preserving evidence. Humans take minutes to hours to log in; an attacker with
a live shell needs seconds to pivot.

This module implements the four containment primitives, in the order that
minimises both blast radius and evidence loss:

  1. ISOLATE   -- replace every security group on the instance with the
                  dedicated quarantine SG (zero ingress, zero egress). The
                  instance keeps running, RAM stays intact, but it can no
                  longer talk to the attacker, to peers, or to the database.
  2. TAG       -- stamp the instance with incident metadata so the ASG
                  lifecycle, dashboards, and responders can see it, and so
                  the "detach from ASG" decision is auditable.
  3. SNAPSHOT  -- EBS snapshots of every attached volume, tagged for
                  forensics, so the disk can be examined offline in an
                  investigation account without touching the live host.
  4. REVOKE    -- deny all IAM role sessions issued before "now" by attaching
                  an inline `aws:TokenIssueTime` deny policy to the instance
                  role. Isolating the network does NOT invalidate credentials
                  the attacker has already exfiltrated -- those work from
                  anywhere on the internet. This is the step most automated
                  responders forget.

Then it publishes a structured incident report to SNS so the on-call engineer
picks up a fully-contained host with an evidence trail, not a fire.

Design rules
------------
* **Idempotent.** Every step checks current state first. Re-running on an
  already-quarantined instance is a no-op that still returns a full report,
  because responders *will* re-run it.
* **DRY_RUN by default in non-production.** Terraform sets DRY_RUN=true
  outside prod. Every mutating call is gated. A containment tool that has
  never been exercised is a liability, so dry-run mode still performs all the
  read calls and produces the real report.
* **Fail-soft, never fail-silent.** A failure in snapshotting must not
  prevent session revocation. Each step records its own status and the
  report surfaces partial success.
* **Dual entrypoint.** `lambda_handler` for the automated path (invoked by
  guardduty_processor or EventBridge), `main()` with argparse for the
  break-glass human path via SSM/CloudShell.

Required IAM (see terraform/iam.tf, role `*-lambda-security-automation`):
  ec2:DescribeInstances, ec2:DescribeVolumes, ec2:DescribeSnapshots,
  ec2:ModifyInstanceAttribute (conditioned on the Project tag),
  ec2:CreateSnapshots, ec2:CreateTags,
  iam:PutRolePolicy, iam:GetRolePolicy,
  sns:Publish

Environment variables
---------------------
  QUARANTINE_SG_ID   (required) security group with no ingress/egress rules
  SNS_TOPIC_ARN      (required) incident notification topic
  PROJECT_NAME       tag value used for sanity checks (default netflix-stream)
  DRY_RUN            "true"/"false" -- default "true" (safe)
  SNAPSHOT_VOLUMES   "true"/"false" -- default "true"
  REVOKE_SESSIONS    "true"/"false" -- default "true"
  LOG_LEVEL          default INFO
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)-8s %(name)s %(message)s",
)
LOGGER = logging.getLogger("threat_response")

QUARANTINE_SG_ID = os.environ.get("QUARANTINE_SG_ID", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
PROJECT_NAME = os.environ.get("PROJECT_NAME", "netflix-stream")
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
SNAPSHOT_VOLUMES = os.environ.get("SNAPSHOT_VOLUMES", "true").lower() == "true"
REVOKE_SESSIONS = os.environ.get("REVOKE_SESSIONS", "true").lower() == "true"

# Name of the inline policy we attach to the instance role. Fixed name so the
# operation is idempotent -- PutRolePolicy overwrites in place rather than
# accumulating one policy per incident (there is a hard limit of 10 inline
# policies per role, and hitting it mid-incident would be catastrophic).
REVOCATION_POLICY_NAME = "AWSRevokeOlderSessions"

QUARANTINE_TAG_KEY = "SecurityStatus"
QUARANTINE_TAG_VALUE = "QUARANTINED"

_BOTO_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=5,
    read_timeout=30,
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


EC2 = _LazyClient("ec2")
IAM = _LazyClient("iam")
SNS = _LazyClient("sns")


class ContainmentError(RuntimeError):
    """Raised only for pre-flight problems that make containment impossible."""


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Step 0 -- discovery
# --------------------------------------------------------------------------- #


def describe_instance(instance_id: str) -> Dict[str, Any]:
    """Return the raw instance description, or raise ContainmentError."""
    try:
        response = EC2.describe_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        raise ContainmentError(
            f"cannot describe {instance_id}: {exc.response['Error']['Message']}"
        ) from exc

    reservations = response.get("Reservations", [])
    if not reservations or not reservations[0].get("Instances"):
        raise ContainmentError(f"instance {instance_id} not found")

    return reservations[0]["Instances"][0]


def _tags_to_dict(tags: Optional[List[Dict[str, str]]]) -> Dict[str, str]:
    return {t["Key"]: t["Value"] for t in (tags or [])}


def _instance_profile_role_name(instance: Dict[str, Any]) -> Optional[str]:
    """
    Resolve the IAM role behind the instance profile.

    The instance description only gives us the *profile* ARN. Roles and
    profiles usually share a name but are not guaranteed to, so we resolve it
    properly -- guessing here would mean silently failing to revoke sessions
    during a live incident.
    """
    profile_arn = (instance.get("IamInstanceProfile") or {}).get("Arn")
    if not profile_arn:
        return None

    profile_name = profile_arn.rsplit("/", 1)[-1]
    try:
        profile = IAM.get_instance_profile(InstanceProfileName=profile_name)
    except ClientError as exc:
        LOGGER.warning("cannot resolve instance profile %s: %s", profile_name, exc)
        return None

    roles = profile["InstanceProfile"].get("Roles", [])
    return roles[0]["RoleName"] if roles else None


# --------------------------------------------------------------------------- #
# Step 1 -- network isolation
# --------------------------------------------------------------------------- #


def isolate_instance(instance: Dict[str, Any]) -> Dict[str, Any]:
    """
    Swap all security groups for the quarantine SG.

    Why replace SGs instead of stopping the instance:
      * Stopping wipes RAM, and RAM is where the interesting evidence lives
        (injected processes, decrypted keys, in-flight C2 config).
      * Stopping triggers the ASG health check and gets the instance replaced,
        destroying the evidence entirely.
      * SG replacement takes effect on the ENI in seconds and cannot be
        undone from inside the guest.
    """
    instance_id = instance["InstanceId"]
    current = [g["GroupId"] for g in instance.get("SecurityGroups", [])]
    result: Dict[str, Any] = {
        "step": "isolate",
        "previous_security_groups": current,
        "quarantine_security_group": QUARANTINE_SG_ID,
    }

    if not QUARANTINE_SG_ID:
        result.update(status="FAILED", detail="QUARANTINE_SG_ID is not configured")
        return result

    if current == [QUARANTINE_SG_ID]:
        result.update(status="ALREADY_ISOLATED", detail="instance already quarantined")
        return result

    if DRY_RUN:
        result.update(status="DRY_RUN", detail="would replace security groups")
        return result

    try:
        EC2.modify_instance_attribute(InstanceId=instance_id, Groups=[QUARANTINE_SG_ID])
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("isolation failed for %s: %s", instance_id, exc)
        result.update(status="FAILED", detail=str(exc))
        return result

    LOGGER.warning(
        "ISOLATED %s -- security groups %s replaced with %s",
        instance_id,
        current,
        QUARANTINE_SG_ID,
    )
    result.update(status="ISOLATED", detail="all network access removed")
    return result


# --------------------------------------------------------------------------- #
# Step 2 -- incident tagging
# --------------------------------------------------------------------------- #


def tag_instance(
    instance: Dict[str, Any], incident_id: str, reason: str
) -> Dict[str, Any]:
    """
    Stamp incident metadata onto the instance.

    These tags do real work, they are not decoration:
      * SecurityStatus=QUARANTINED is matched by the CloudWatch dashboard and
        by this module's own idempotency checks.
      * IncidentId ties the host to the SNS alert and the snapshots.
      * Removing the instance from load-balancer rotation is handled by the
        ELB health check failing once the SG blocks the health probe -- we do
        not need to (and must not) terminate it.
    """
    instance_id = instance["InstanceId"]
    tags = [
        {"Key": QUARANTINE_TAG_KEY, "Value": QUARANTINE_TAG_VALUE},
        {"Key": "IncidentId", "Value": incident_id},
        {"Key": "QuarantinedAt", "Value": _iso(_utcnow())},
        # Tag values are limited to 256 characters; finding titles can be long.
        {"Key": "QuarantineReason", "Value": reason[:255]},
    ]
    result: Dict[str, Any] = {"step": "tag", "tags": _tags_to_dict(tags)}

    if DRY_RUN:
        result.update(status="DRY_RUN", detail="would apply incident tags")
        return result

    try:
        EC2.create_tags(Resources=[instance_id], Tags=tags)
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("tagging failed for %s: %s", instance_id, exc)
        result.update(status="FAILED", detail=str(exc))
        return result

    result.update(status="TAGGED", detail=f"{len(tags)} tags applied")
    return result


# --------------------------------------------------------------------------- #
# Step 3 -- forensic snapshots
# --------------------------------------------------------------------------- #


def snapshot_volumes(instance: Dict[str, Any], incident_id: str) -> Dict[str, Any]:
    """
    Create a crash-consistent snapshot set of every attached EBS volume.

    `create_snapshots` (plural) snapshots all volumes of an instance in one
    call and, critically, keeps them consistent with each other -- important
    when logs live on a separate volume from the root filesystem.

    Snapshots are tagged so that (a) lifecycle policies do not garbage-collect
    evidence, and (b) they can be shared with a forensics account by tag.
    """
    instance_id = instance["InstanceId"]
    volumes = [
        bd["Ebs"]["VolumeId"]
        for bd in instance.get("BlockDeviceMappings", [])
        if bd.get("Ebs", {}).get("VolumeId")
    ]
    result: Dict[str, Any] = {
        "step": "snapshot",
        "volumes": volumes,
        "snapshot_ids": [],
    }

    if not SNAPSHOT_VOLUMES:
        result.update(status="SKIPPED", detail="SNAPSHOT_VOLUMES disabled")
        return result

    if not volumes:
        result.update(status="SKIPPED", detail="no EBS volumes attached")
        return result

    existing = _existing_incident_snapshots(incident_id)
    if existing:
        result.update(
            status="ALREADY_SNAPSHOTTED",
            snapshot_ids=existing,
            detail=f"{len(existing)} snapshot(s) already exist for {incident_id}",
        )
        return result

    if DRY_RUN:
        result.update(
            status="DRY_RUN", detail=f"would snapshot {len(volumes)} volume(s)"
        )
        return result

    tag_specs = [
        {
            "ResourceType": "snapshot",
            "Tags": [
                {"Key": "Name", "Value": f"forensic-{instance_id}-{incident_id}"},
                {"Key": "IncidentId", "Value": incident_id},
                {"Key": "Purpose", "Value": "forensic-evidence"},
                {"Key": "SourceInstanceId", "Value": instance_id},
                {"Key": "Project", "Value": PROJECT_NAME},
                # Explicit retention marker: evidence must survive the normal
                # snapshot lifecycle policy.
                {"Key": "RetentionPolicy", "Value": "legal-hold"},
                {"Key": "CreatedAt", "Value": _iso(_utcnow())},
            ],
        }
    ]

    try:
        response = EC2.create_snapshots(
            Description=f"Forensic capture for incident {incident_id} ({instance_id})",
            InstanceSpecification={
                "InstanceId": instance_id,
                # Do NOT exclude the boot volume -- persistence mechanisms
                # (systemd units, cron, modified binaries) live there.
                "ExcludeBootVolume": False,
            },
            CopyTagsFromSource="volume",
            TagSpecifications=tag_specs,
        )
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("snapshot failed for %s: %s", instance_id, exc)
        result.update(status="FAILED", detail=str(exc))
        return result

    snapshot_ids = [s["SnapshotId"] for s in response.get("Snapshots", [])]
    LOGGER.info("created forensic snapshots %s for %s", snapshot_ids, instance_id)
    result.update(
        status="SNAPSHOTTED",
        snapshot_ids=snapshot_ids,
        detail=f"{len(snapshot_ids)} snapshot(s) created",
    )
    return result


def _existing_incident_snapshots(incident_id: str) -> List[str]:
    """Idempotency guard: have we already captured evidence for this incident?"""
    try:
        response = EC2.describe_snapshots(
            OwnerIds=["self"],
            Filters=[{"Name": "tag:IncidentId", "Values": [incident_id]}],
        )
    except (ClientError, BotoCoreError) as exc:
        LOGGER.warning("could not check for existing snapshots: %s", exc)
        return []
    return [s["SnapshotId"] for s in response.get("Snapshots", [])]


# --------------------------------------------------------------------------- #
# Step 4 -- credential revocation
# --------------------------------------------------------------------------- #


def revoke_role_sessions(role_name: Optional[str], incident_id: str) -> Dict[str, Any]:
    """
    Invalidate every credential the instance role has issued up to now.

    There is no API to "delete" an STS session. The supported mechanism is an
    inline deny policy conditioned on `aws:TokenIssueTime` -- any session
    minted before the cut-off is denied on every action, while the role can
    still mint fresh (clean) credentials for the replacement instance.

    Why this matters: an attacker who read the instance metadata service has
    credentials that are valid *from their own laptop*. Network isolation does
    nothing about that. Skipping this step means the containment is theatre.
    """
    result: Dict[str, Any] = {"step": "revoke_sessions", "role": role_name}

    if not REVOKE_SESSIONS:
        result.update(status="SKIPPED", detail="REVOKE_SESSIONS disabled")
        return result

    if not role_name:
        result.update(
            status="SKIPPED", detail="instance has no IAM instance profile role"
        )
        return result

    cutoff = _iso(_utcnow())
    policy_document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyAllSessionsIssuedBeforeIncidentCutoff",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
            }
        ],
    }
    result["cutoff"] = cutoff

    if DRY_RUN:
        result.update(
            status="DRY_RUN",
            detail=f"would attach {REVOCATION_POLICY_NAME} to {role_name}",
            policy=policy_document,
        )
        return result

    try:
        IAM.put_role_policy(
            RoleName=role_name,
            PolicyName=REVOCATION_POLICY_NAME,
            PolicyDocument=json.dumps(policy_document),
        )
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("session revocation failed for role %s: %s", role_name, exc)
        result.update(status="FAILED", detail=str(exc))
        return result

    LOGGER.warning(
        "REVOKED all sessions for role %s issued before %s (incident %s)",
        role_name,
        cutoff,
        incident_id,
    )
    result.update(
        status="REVOKED",
        detail=f"sessions issued before {cutoff} are now denied",
    )
    return result


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #


def build_report(
    instance: Dict[str, Any],
    incident_id: str,
    reason: str,
    steps: List[Dict[str, Any]],
) -> Dict[str, Any]:
    tags = _tags_to_dict(instance.get("Tags"))
    failed = [s["step"] for s in steps if s.get("status") == "FAILED"]

    return {
        "incident_id": incident_id,
        "timestamp": _iso(_utcnow()),
        "dry_run": DRY_RUN,
        "outcome": "PARTIAL" if failed else ("SIMULATED" if DRY_RUN else "CONTAINED"),
        "failed_steps": failed,
        "reason": reason,
        "instance": {
            "instance_id": instance["InstanceId"],
            "instance_type": instance.get("InstanceType"),
            "private_ip": instance.get("PrivateIpAddress"),
            "public_ip": instance.get("PublicIpAddress"),
            "availability_zone": (instance.get("Placement") or {}).get(
                "AvailabilityZone"
            ),
            "vpc_id": instance.get("VpcId"),
            "subnet_id": instance.get("SubnetId"),
            "state": (instance.get("State") or {}).get("Name"),
            "launch_time": (
                _iso(instance["LaunchTime"]) if instance.get("LaunchTime") else None
            ),
            "name": tags.get("Name"),
            "role": tags.get("Role"),
            "project": tags.get("Project"),
        },
        "steps": steps,
        "next_actions": [
            "Runbook 1.1 -- confirm the GuardDuty finding and classify the incident.",
            "Do NOT terminate the instance: RAM and disk are the only evidence.",
            "Connect for triage via SSM Session Manager only from the "
            "incident-responder break-glass role (MFA required).",
            "Share the forensic snapshots (tag Purpose=forensic-evidence) with "
            "the investigation account before any cleanup.",
            "Once evidence is captured, detach the instance from the Auto "
            "Scaling group so a clean replacement is launched.",
            "Remove the AWSRevokeOlderSessions inline policy only after the "
            "root cause is understood and the AMI/bootstrap is patched.",
        ],
    }


def publish_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Send the incident report to SNS (best effort -- never blocks containment)."""
    result: Dict[str, Any] = {"step": "notify"}

    if not SNS_TOPIC_ARN:
        result.update(status="SKIPPED", detail="SNS_TOPIC_ARN is not configured")
        return result

    instance_id = report["instance"]["instance_id"]
    prefix = "[DRY RUN] " if DRY_RUN else ""
    subject = f"{prefix}Host contained: {instance_id} ({report['outcome']})"[:100]

    if DRY_RUN:
        LOGGER.info("DRY RUN -- would publish report:\n%s", json.dumps(report, indent=2))
        result.update(status="DRY_RUN", detail="report not published")
        return result

    try:
        SNS.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject,
            Message=json.dumps(report, indent=2, default=str),
            MessageAttributes={
                "incident_id": {
                    "DataType": "String",
                    "StringValue": report["incident_id"],
                },
                "outcome": {"DataType": "String", "StringValue": report["outcome"]},
            },
        )
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("failed to publish incident report: %s", exc)
        result.update(status="FAILED", detail=str(exc))
        return result

    result.update(status="PUBLISHED", detail=f"sent to {SNS_TOPIC_ARN}")
    return result


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def contain_instance(
    instance_id: str,
    reason: str = "manual containment request",
    incident_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Run the full containment workflow against a single instance.

    Ordering is deliberate: isolate first (stop the bleeding), then tag, then
    snapshot (evidence), then revoke credentials. Revocation is last because
    the response Lambda itself uses a *different* role -- but if the instance
    role were revoked first and it happened to share the role with something
    we need, we would rather have already achieved isolation.
    """
    incident_id = incident_id or f"INC-{_utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    LOGGER.info(
        "containment start instance=%s incident=%s dry_run=%s",
        instance_id,
        incident_id,
        DRY_RUN,
    )

    instance = describe_instance(instance_id)

    project = _tags_to_dict(instance.get("Tags")).get("Project")
    if project and project != PROJECT_NAME:
        # Safety rail: the IAM policy also enforces this with a tag condition,
        # but failing fast here gives a readable error instead of AccessDenied.
        raise ContainmentError(
            f"refusing to contain {instance_id}: Project tag is {project!r}, "
            f"expected {PROJECT_NAME!r}"
        )

    steps: List[Dict[str, Any]] = [
        isolate_instance(instance),
        tag_instance(instance, incident_id, reason),
        snapshot_volumes(instance, incident_id),
        revoke_role_sessions(_instance_profile_role_name(instance), incident_id),
    ]

    report = build_report(instance, incident_id, reason, steps)
    report["steps"].append(publish_report(report))

    LOGGER.info("containment complete outcome=%s", report["outcome"])
    return report


# --------------------------------------------------------------------------- #
# Lambda entrypoint
# --------------------------------------------------------------------------- #


def _extract_instance_ids(event: Dict[str, Any]) -> List[str]:
    """
    Accept the three shapes this function is invoked with:

      1. Direct invocation from guardduty_processor:
         {"instance_ids": [...], "reason": "...", "incident_id": "..."}
      2. Direct single-instance invocation: {"instance_id": "i-..."}
      3. A raw GuardDuty EventBridge event, so a responder can wire this
         Lambda straight to an EventBridge rule without a middle step.
    """
    if event.get("instance_ids"):
        return list(event["instance_ids"])
    if event.get("instance_id"):
        return [event["instance_id"]]

    detail = event.get("detail") or {}
    resource = detail.get("resource") or {}
    instance_details = resource.get("instanceDetails") or {}
    if instance_details.get("instanceId"):
        return [instance_details["instanceId"]]

    # EKS runtime-monitoring findings nest the host under ecsClusterDetails /
    # eksClusterDetails; both carry instanceDetails when the host is EC2.
    for key in ("eksClusterDetails", "ecsClusterDetails"):
        nested = (resource.get(key) or {}).get("instanceDetails") or {}
        if nested.get("instanceId"):
            return [nested["instanceId"]]

    return []


def _extract_reason(event: Dict[str, Any]) -> str:
    if event.get("reason"):
        return str(event["reason"])
    detail = event.get("detail") or {}
    if detail.get("type"):
        severity = detail.get("severity", "?")
        return f"GuardDuty {detail['type']} (severity {severity})"
    return "manual containment request"


def lambda_handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    """AWS Lambda entrypoint."""
    LOGGER.info("event: %s", json.dumps(event, default=str)[:2000])

    instance_ids = _extract_instance_ids(event)
    if not instance_ids:
        LOGGER.error("no instance id found in event -- nothing to contain")
        return {
            "statusCode": 400,
            "body": {"error": "no instance id present in event"},
        }

    reason = _extract_reason(event)
    incident_id = event.get("incident_id")

    reports: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for instance_id in instance_ids:
        try:
            reports.append(contain_instance(instance_id, reason, incident_id))
        except ContainmentError as exc:
            LOGGER.error("containment aborted for %s: %s", instance_id, exc)
            errors.append({"instance_id": instance_id, "error": str(exc)})
        except Exception as exc:  # noqa: BLE001 -- never crash the responder
            LOGGER.exception("unexpected failure containing %s", instance_id)
            errors.append({"instance_id": instance_id, "error": repr(exc)})

    return {
        "statusCode": 200 if reports and not errors else 207 if reports else 500,
        "body": {
            "dry_run": DRY_RUN,
            "contained": [r["instance"]["instance_id"] for r in reports],
            "errors": errors,
            "reports": reports,
        },
    }


# --------------------------------------------------------------------------- #
# CLI entrypoint (break-glass path)
# --------------------------------------------------------------------------- #


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Contain a compromised streaming origin instance: isolate, tag, "
            "snapshot for forensics, and revoke IAM sessions."
        ),
        epilog=(
            "Example:\n"
            "  QUARANTINE_SG_ID=sg-0123 SNS_TOPIC_ARN=arn:aws:sns:... \\\n"
            "  python3 threat_response.py --instance-id i-0abc --execute \\\n"
            "      --reason 'CryptoCurrency:EC2/BitcoinTool.B!DNS'"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--instance-id",
        required=True,
        action="append",
        dest="instance_ids",
        help="instance to contain (repeatable)",
    )
    parser.add_argument(
        "--reason",
        default="manual containment request",
        help="human/finding-supplied justification, recorded in tags and SNS",
    )
    parser.add_argument("--incident-id", help="reuse an existing incident identifier")
    parser.add_argument(
        "--quarantine-sg",
        help="override QUARANTINE_SG_ID",
    )
    parser.add_argument(
        "--no-snapshot",
        action="store_true",
        help="skip forensic snapshots (not recommended)",
    )
    parser.add_argument(
        "--no-revoke",
        action="store_true",
        help="skip IAM session revocation (not recommended)",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="actually perform containment; without this flag the tool dry-runs",
    )
    args = parser.parse_args(argv)

    # CLI flags win over environment configuration.
    global DRY_RUN, QUARANTINE_SG_ID, SNAPSHOT_VOLUMES, REVOKE_SESSIONS
    DRY_RUN = not args.execute
    if args.quarantine_sg:
        QUARANTINE_SG_ID = args.quarantine_sg
    if args.no_snapshot:
        SNAPSHOT_VOLUMES = False
    if args.no_revoke:
        REVOKE_SESSIONS = False

    if DRY_RUN:
        LOGGER.warning("DRY RUN -- no changes will be made. Pass --execute to commit.")

    exit_code = 0
    for instance_id in args.instance_ids:
        try:
            report = contain_instance(instance_id, args.reason, args.incident_id)
            print(json.dumps(report, indent=2, default=str))
            if report["failed_steps"]:
                exit_code = 2
        except ContainmentError as exc:
            LOGGER.error("%s", exc)
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
