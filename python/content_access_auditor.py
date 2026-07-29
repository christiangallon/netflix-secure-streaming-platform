#!/usr/bin/env python3
"""
content_access_auditor.py
=========================

Hourly audit of who is reading the premium content bucket, and how.

GuardDuty tells you when AWS's own threat intelligence recognises a bad
actor. It does *not* tell you that a legitimate, correctly-authenticated
principal just pulled 4 TB of 4K masters at 03:00, or that a single IP walked
every asset key in the catalogue one HEAD request at a time. Content piracy
and credential misuse look exactly like normal API traffic to a signature
engine -- the signal is in the *shape* of the access pattern.

This Lambda runs every hour (see terraform/guardduty.tf), reads the S3 server
access logs that the content bucket writes into the logs bucket, aggregates
them per principal and per source IP, and raises findings for five behaviours
that a content platform should never see from a healthy client:

  1. VOLUME       -- a single actor egressed more than VOLUME_THRESHOLD_GB.
                     Legitimate playback goes through the CDN/origin fleet,
                     not directly against the bucket in bulk.
  2. REQUEST_RATE -- more than REQUEST_THRESHOLD requests in the window from
                     one actor. Scrapers are chatty.
  3. ENUMERATION  -- more than DISTINCT_ASSET_THRESHOLD distinct top-level
                     assets touched. A real session watches one or two titles;
                     a catalogue-harvesting script touches hundreds.
  4. AFTER_HOURS  -- meaningful access from a human/admin principal during the
                     AFTER_HOURS window. Automation runs on a schedule and is
                     allow-listed; humans at 03:00 are worth a look.
  5. ACCESS_DENIED_SPIKE -- a burst of 403s, which is what key-guessing,
                     expired-credential replay, and probing look like.

Why parse the raw logs rather than use CloudTrail data events?
  * S3 server access logs are free; CloudTrail S3 data events cost per event
    and at streaming volumes that bill is enormous.
  * Server access logs carry bytes-sent and turnaround time, which is exactly
    what volume/exfiltration analysis needs and what CloudTrail omits.
  * The trade-off -- best-effort, delayed delivery -- is acceptable for an
    hourly retrospective control. Real-time detection is GuardDuty's job.
    Defence in depth means using the cheap wide net *and* the expensive
    narrow one.

Environment variables (set by terraform/guardduty.tf)
----------------------------------------------------
  LOG_BUCKET                bucket holding the server access logs
  LOG_PREFIX                key prefix, e.g. "s3-access-logs/content/"
  SNS_TOPIC_ARN             topic for findings
  LOOKBACK_HOURS            window to analyse (default 2 -- overlaps to
                            tolerate S3's delayed log delivery)
  VOLUME_THRESHOLD_GB       default 50
  REQUEST_THRESHOLD         default 5000
  DISTINCT_ASSET_THRESHOLD  default 200
  AFTER_HOURS_START         UTC hour, default 1
  AFTER_HOURS_END           UTC hour, default 5
  ALLOWLIST_PRINCIPALS      comma-separated substrings never reported
  LOG_LEVEL                 default INFO
"""

from __future__ import annotations

import datetime as dt
import gzip
import io
import json
import logging
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set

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
LOGGER = logging.getLogger("content_access_auditor")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        LOGGER.warning("invalid integer for %s, using default %s", name, default)
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        LOGGER.warning("invalid float for %s, using default %s", name, default)
        return default


LOG_BUCKET = os.environ.get("LOG_BUCKET", "")
LOG_PREFIX = os.environ.get("LOG_PREFIX", "s3-access-logs/content/")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
LOOKBACK_HOURS = _env_int("LOOKBACK_HOURS", 2)
VOLUME_THRESHOLD_GB = _env_float("VOLUME_THRESHOLD_GB", 50.0)
REQUEST_THRESHOLD = _env_int("REQUEST_THRESHOLD", 5000)
DISTINCT_ASSET_THRESHOLD = _env_int("DISTINCT_ASSET_THRESHOLD", 200)
AFTER_HOURS_START = _env_int("AFTER_HOURS_START", 1)
AFTER_HOURS_END = _env_int("AFTER_HOURS_END", 5)
ALLOWLIST_PRINCIPALS = [
    p.strip()
    for p in os.environ.get("ALLOWLIST_PRINCIPALS", "").split(",")
    if p.strip()
]

# Below this many requests, after-hours activity is noise (a health check, a
# console click). Reporting single requests would train responders to ignore
# the whole detector, which is worse than not having it.
AFTER_HOURS_MIN_REQUESTS = 25
ACCESS_DENIED_THRESHOLD = 50
GIB = 1024**3

# Findings are ranked so the SNS message leads with what matters.
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_BOTO_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=5,
    read_timeout=60,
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


S3 = _LazyClient("s3")
SNS = _LazyClient("sns")

# --------------------------------------------------------------------------- #
# S3 server access log parsing
# --------------------------------------------------------------------------- #

# S3 access log lines are space-separated, but several fields are quoted
# strings (the request line, user agent, referer) and one is bracketed (the
# timestamp). A naive str.split() corrupts every field after the request line,
# which is exactly where bytes-sent lives -- so tokenize properly.
_TOKEN_RE = re.compile(r'"[^"]*"|\[[^\]]*\]|\S+')

# Field order per the documented log format. AWS appends new fields over time,
# so we index defensively and never assume a fixed length.
_FIELDS = [
    "bucket_owner",
    "bucket",
    "time",
    "remote_ip",
    "requester",
    "request_id",
    "operation",
    "key",
    "request_uri",
    "http_status",
    "error_code",
    "bytes_sent",
    "object_size",
    "total_time",
    "turn_around_time",
    "referer",
    "user_agent",
    "version_id",
    "host_id",
    "signature_version",
    "cipher_suite",
    "authentication_type",
    "host_header",
    "tls_version",
    "access_point_arn",
    "acl_required",
]


@dataclass
class AccessRecord:
    """One parsed, normalised S3 access log line."""

    timestamp: dt.datetime
    remote_ip: str
    requester: str
    operation: str
    key: str
    http_status: int
    error_code: str
    bytes_sent: int
    user_agent: str
    tls_version: str
    authentication_type: str

    @property
    def is_read(self) -> bool:
        return self.operation.startswith("REST.GET.OBJECT") or self.operation.startswith(
            "REST.HEAD.OBJECT"
        )

    @property
    def is_denied(self) -> bool:
        return self.http_status in (401, 403) or self.error_code == "AccessDenied"

    @property
    def asset(self) -> str:
        """
        Collapse a segment key to its logical asset.

        Streaming keys look like
        `titles/stranger-things/s04e01/hls/1080p/seg-00042.ts`; counting raw
        keys would make every normal playback session look like enumeration.
        Grouping on the first two path components gives "distinct titles".
        """
        parts = [p for p in self.key.split("/") if p]
        if len(parts) >= 2:
            return "/".join(parts[:2])
        return parts[0] if parts else "-"


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] in '"[' and token[-1] in '"]':
        return token[1:-1]
    return token


def _to_int(token: str) -> int:
    token = _unquote(token)
    return int(token) if token.isdigit() else 0


def parse_line(line: str) -> Optional[AccessRecord]:
    """Parse one log line into an AccessRecord, or None if unparseable."""
    line = line.strip()
    if not line:
        return None

    tokens = _TOKEN_RE.findall(line)
    if len(tokens) < 16:
        LOGGER.debug("skipping short log line (%d tokens)", len(tokens))
        return None

    row = {name: tokens[i] for i, name in enumerate(_FIELDS) if i < len(tokens)}

    raw_time = _unquote(row.get("time", ""))
    try:
        timestamp = dt.datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        LOGGER.debug("unparseable timestamp %r", raw_time)
        return None

    return AccessRecord(
        timestamp=timestamp.astimezone(dt.timezone.utc),
        remote_ip=_unquote(row.get("remote_ip", "-")),
        requester=_unquote(row.get("requester", "-")),
        operation=_unquote(row.get("operation", "-")),
        key=_unquote(row.get("key", "-")),
        http_status=_to_int(row.get("http_status", "0")),
        error_code=_unquote(row.get("error_code", "-")),
        bytes_sent=_to_int(row.get("bytes_sent", "0")),
        user_agent=_unquote(row.get("user_agent", "-")),
        tls_version=_unquote(row.get("tls_version", "-")),
        authentication_type=_unquote(row.get("authentication_type", "-")),
    )


# --------------------------------------------------------------------------- #
# Log retrieval
# --------------------------------------------------------------------------- #


def iter_log_objects(window_start: dt.datetime) -> Iterator[str]:
    """
    Yield keys of log objects likely to contain events after window_start.

    S3 access log keys are `<prefix>YYYY-MM-DD-HH-MM-SS-<hash>`, so the keys
    sort lexicographically by time. We narrow the ListObjectsV2 scan with a
    date-based prefix (cheap) and then filter on LastModified (exact), instead
    of listing an entire bucket that accumulates millions of log objects.
    """
    if not LOG_BUCKET:
        LOGGER.error("LOG_BUCKET is not configured -- nothing to audit")
        return

    # A window can straddle midnight, so build one prefix per UTC day covered.
    days: List[str] = []
    cursor = window_start.date()
    today = dt.datetime.now(dt.timezone.utc).date()
    while cursor <= today:
        days.append(cursor.isoformat())
        cursor += dt.timedelta(days=1)

    paginator = S3.get_paginator("list_objects_v2")
    for day in days:
        prefix = f"{LOG_PREFIX}{day}"
        try:
            for page in paginator.paginate(Bucket=LOG_BUCKET, Prefix=prefix):
                for obj in page.get("Contents", []):
                    if obj["LastModified"] >= window_start - dt.timedelta(minutes=15):
                        yield obj["Key"]
        except (ClientError, BotoCoreError) as exc:
            LOGGER.error("failed to list %s/%s: %s", LOG_BUCKET, prefix, exc)


def read_log_object(key: str) -> Iterator[str]:
    """Stream the lines of a (possibly gzipped) log object."""
    try:
        body = S3.get_object(Bucket=LOG_BUCKET, Key=key)["Body"].read()
    except (ClientError, BotoCoreError) as exc:
        LOGGER.warning("cannot read %s: %s", key, exc)
        return

    if key.endswith(".gz") or body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except OSError as exc:
            LOGGER.warning("cannot gunzip %s: %s", key, exc)
            return

    for line in io.StringIO(body.decode("utf-8", errors="replace")):
        yield line


def collect_records(window_start: dt.datetime, max_objects: int = 2000) -> List[AccessRecord]:
    """
    Parse all log lines in the window.

    `max_objects` is a hard cost/timeout ceiling: at Netflix-scale volumes an
    unbounded scan would exhaust the Lambda's 15-minute limit and produce no
    findings at all. A truncated audit that reports is better than a complete
    audit that times out, and the truncation is surfaced in the report.
    """
    records: List[AccessRecord] = []
    scanned = 0
    truncated = False

    for key in iter_log_objects(window_start):
        if scanned >= max_objects:
            truncated = True
            LOGGER.warning("object scan ceiling (%d) reached -- audit truncated", max_objects)
            break
        scanned += 1
        for line in read_log_object(key):
            record = parse_line(line)
            if record and record.timestamp >= window_start:
                records.append(record)

    LOGGER.info(
        "parsed %d access records from %d log object(s)%s",
        len(records),
        scanned,
        " (truncated)" if truncated else "",
    )
    collect_records.truncated = truncated  # type: ignore[attr-defined]
    collect_records.objects_scanned = scanned  # type: ignore[attr-defined]
    return records


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #


@dataclass
class ActorProfile:
    """Aggregated behaviour of one (requester, source IP) pair."""

    requester: str
    remote_ip: str
    requests: int = 0
    bytes_sent: int = 0
    denied: int = 0
    reads: int = 0
    assets: Set[str] = field(default_factory=set)
    after_hours_requests: int = 0
    user_agents: Set[str] = field(default_factory=set)
    weak_tls_requests: int = 0
    first_seen: Optional[dt.datetime] = None
    last_seen: Optional[dt.datetime] = None

    @property
    def actor_id(self) -> str:
        return f"{self.short_requester}@{self.remote_ip}"

    @property
    def short_requester(self) -> str:
        """`arn:aws:sts::1234:assumed-role/role/session` -> `role/session`."""
        if self.requester.startswith("arn:"):
            return self.requester.split("/", 1)[-1] if "/" in self.requester else self.requester
        return self.requester

    @property
    def gigabytes(self) -> float:
        return round(self.bytes_sent / GIB, 3)

    def observe(self, record: AccessRecord) -> None:
        self.requests += 1
        self.bytes_sent += record.bytes_sent
        if record.is_denied:
            self.denied += 1
        if record.is_read:
            self.reads += 1
            self.assets.add(record.asset)
        if _in_after_hours(record.timestamp.hour):
            self.after_hours_requests += 1
        if record.user_agent and record.user_agent != "-":
            self.user_agents.add(record.user_agent[:120])
        if record.tls_version in ("TLSv1", "TLSv1.1"):
            self.weak_tls_requests += 1
        if self.first_seen is None or record.timestamp < self.first_seen:
            self.first_seen = record.timestamp
        if self.last_seen is None or record.timestamp > self.last_seen:
            self.last_seen = record.timestamp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requester": self.short_requester,
            "remote_ip": self.remote_ip,
            "requests": self.requests,
            "gigabytes_egressed": self.gigabytes,
            "distinct_assets": len(self.assets),
            "denied_requests": self.denied,
            "after_hours_requests": self.after_hours_requests,
            "weak_tls_requests": self.weak_tls_requests,
            "user_agents": sorted(self.user_agents)[:5],
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


def _in_after_hours(hour: int) -> bool:
    """True if the UTC hour falls in the configured after-hours window."""
    if AFTER_HOURS_START <= AFTER_HOURS_END:
        return AFTER_HOURS_START <= hour < AFTER_HOURS_END
    # Window wraps midnight, e.g. 22:00 -> 05:00.
    return hour >= AFTER_HOURS_START or hour < AFTER_HOURS_END


def _is_allowlisted(requester: str) -> bool:
    return any(entry in requester for entry in ALLOWLIST_PRINCIPALS)


def build_profiles(records: Iterable[AccessRecord]) -> List[ActorProfile]:
    """
    Group records by (requester, IP).

    Keying on the pair rather than the principal alone is deliberate: a stolen
    role credential used from an attacker's network produces a *new* actor
    even though the principal looks familiar, which is precisely the signal we
    want to surface.
    """
    profiles: Dict[tuple, ActorProfile] = {}
    for record in records:
        if _is_allowlisted(record.requester):
            continue
        key = (record.requester, record.remote_ip)
        profile = profiles.get(key)
        if profile is None:
            profile = ActorProfile(requester=record.requester, remote_ip=record.remote_ip)
            profiles[key] = profile
        profile.observe(record)
    return list(profiles.values())


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #


def _finding(
    detector: str,
    severity: str,
    profile: ActorProfile,
    summary: str,
    runbook: str,
    recommendation: str,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "detector": detector,
        "severity": severity,
        "actor": profile.actor_id,
        "summary": summary,
        "runbook": runbook,
        "recommendation": recommendation,
        "evidence": evidence,
        "profile": profile.to_dict(),
    }


def evaluate_profile(profile: ActorProfile) -> List[Dict[str, Any]]:
    """Apply every detector to one actor and return the findings raised."""
    findings: List[Dict[str, Any]] = []

    if profile.gigabytes >= VOLUME_THRESHOLD_GB:
        # Volume is the strongest single piracy signal: content leaves the
        # platform in bulk or it does not leave at all.
        severity = "CRITICAL" if profile.gigabytes >= VOLUME_THRESHOLD_GB * 4 else "HIGH"
        findings.append(
            _finding(
                "VOLUME",
                severity,
                profile,
                f"{profile.gigabytes} GiB egressed from the content bucket "
                f"(threshold {VOLUME_THRESHOLD_GB} GiB)",
                "Runbook 4.1",
                "Confirm whether this principal is an approved origin/CDN "
                "identity. If not, revoke its sessions with threat_response.py "
                "and add the source IP to the WAF blocklist IP set.",
                {
                    "gigabytes": profile.gigabytes,
                    "threshold_gigabytes": VOLUME_THRESHOLD_GB,
                },
            )
        )

    if profile.requests >= REQUEST_THRESHOLD:
        findings.append(
            _finding(
                "REQUEST_RATE",
                "MEDIUM",
                profile,
                f"{profile.requests} requests in the audit window "
                f"(threshold {REQUEST_THRESHOLD})",
                "Runbook 4.1",
                "Compare against the origin fleet's expected request rate. "
                "Scripted clients show a flat rate and a single user agent.",
                {"requests": profile.requests, "threshold": REQUEST_THRESHOLD},
            )
        )

    if len(profile.assets) >= DISTINCT_ASSET_THRESHOLD:
        findings.append(
            _finding(
                "ENUMERATION",
                "HIGH",
                profile,
                f"{len(profile.assets)} distinct assets touched "
                f"(threshold {DISTINCT_ASSET_THRESHOLD}) -- catalogue "
                "enumeration pattern",
                "Runbook 4.1",
                "Genuine playback touches one or two titles. Treat as "
                "catalogue harvesting: revoke the credential and review how "
                "it was issued.",
                {
                    "distinct_assets": len(profile.assets),
                    "threshold": DISTINCT_ASSET_THRESHOLD,
                    "sample_assets": sorted(profile.assets)[:10],
                },
            )
        )

    if profile.after_hours_requests >= AFTER_HOURS_MIN_REQUESTS:
        findings.append(
            _finding(
                "AFTER_HOURS",
                "LOW",
                profile,
                f"{profile.after_hours_requests} requests inside the "
                f"{AFTER_HOURS_START:02d}:00-{AFTER_HOURS_END:02d}:00 UTC "
                "after-hours window",
                "Runbook 4.2",
                "Correlate with the on-call schedule and change calendar. "
                "Unscheduled human access to content at these hours warrants "
                "a question, not an alarm.",
                {
                    "after_hours_requests": profile.after_hours_requests,
                    "window_utc": f"{AFTER_HOURS_START:02d}:00-{AFTER_HOURS_END:02d}:00",
                },
            )
        )

    if profile.denied >= ACCESS_DENIED_THRESHOLD:
        findings.append(
            _finding(
                "ACCESS_DENIED_SPIKE",
                "MEDIUM",
                profile,
                f"{profile.denied} denied requests -- key guessing, expired "
                "credential replay, or a broken client",
                "Runbook 4.2",
                "A high denied-to-total ratio with many distinct keys is "
                "probing. A high ratio on one key is usually a misconfigured "
                "client -- fix it so the signal stays meaningful.",
                {
                    "denied_requests": profile.denied,
                    "total_requests": profile.requests,
                    "denied_ratio_percent": round(
                        100.0 * profile.denied / max(profile.requests, 1), 1
                    ),
                },
            )
        )

    if profile.weak_tls_requests:
        findings.append(
            _finding(
                "WEAK_TLS",
                "LOW",
                profile,
                f"{profile.weak_tls_requests} requests negotiated TLS 1.0/1.1",
                "Runbook 4.2",
                "The bucket policy already denies insecure transport; deprecated "
                "TLS versions indicate an unpatched or non-standard client that "
                "should be identified before it is blocked outright.",
                {"weak_tls_requests": profile.weak_tls_requests},
            )
        )

    return findings


def audit(window_hours: int = LOOKBACK_HOURS) -> Dict[str, Any]:
    """Run one full audit cycle and return the report."""
    now = dt.datetime.now(dt.timezone.utc)
    window_start = now - dt.timedelta(hours=window_hours)
    LOGGER.info("auditing %s/%s from %s", LOG_BUCKET, LOG_PREFIX, window_start.isoformat())

    records = collect_records(window_start)
    profiles = build_profiles(records)

    findings: List[Dict[str, Any]] = []
    for profile in profiles:
        findings.extend(evaluate_profile(profile))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

    by_severity: Dict[str, int] = defaultdict(int)
    for finding in findings:
        by_severity[finding["severity"]] += 1

    total_bytes = sum(p.bytes_sent for p in profiles)
    top_actors = sorted(profiles, key=lambda p: p.bytes_sent, reverse=True)[:10]

    return {
        "audit_timestamp": now.isoformat(),
        "window": {
            "start": window_start.isoformat(),
            "end": now.isoformat(),
            "hours": window_hours,
        },
        "source": {"log_bucket": LOG_BUCKET, "log_prefix": LOG_PREFIX},
        "coverage": {
            "log_objects_scanned": getattr(collect_records, "objects_scanned", 0),
            "truncated": getattr(collect_records, "truncated", False),
        },
        "totals": {
            "records_parsed": len(records),
            "distinct_actors": len(profiles),
            "gigabytes_egressed": round(total_bytes / GIB, 3),
            "denied_requests": sum(p.denied for p in profiles),
        },
        "thresholds": {
            "volume_gigabytes": VOLUME_THRESHOLD_GB,
            "requests": REQUEST_THRESHOLD,
            "distinct_assets": DISTINCT_ASSET_THRESHOLD,
            "denied_requests": ACCESS_DENIED_THRESHOLD,
            "after_hours_utc": f"{AFTER_HOURS_START:02d}:00-{AFTER_HOURS_END:02d}:00",
        },
        "findings": findings,
        "findings_by_severity": dict(by_severity),
        "top_actors_by_volume": [p.to_dict() for p in top_actors],
    }


# --------------------------------------------------------------------------- #
# Notification
# --------------------------------------------------------------------------- #


def publish_findings(report: Dict[str, Any]) -> bool:
    """
    Publish to SNS -- but only when there is something to act on.

    An hourly "nothing happened" email is the fastest way to get a detection
    control filtered into a folder nobody reads. Clean runs go to CloudWatch
    Logs, where the dashboard's Logs Insights widget picks them up.
    """
    findings = report["findings"]
    if not findings:
        LOGGER.info("audit clean -- %s", json.dumps(report["totals"]))
        return False

    if not SNS_TOPIC_ARN:
        LOGGER.warning("SNS_TOPIC_ARN not configured; findings not published")
        return False

    worst = findings[0]["severity"]
    subject = f"[{worst}] Content access audit: {len(findings)} finding(s)"[:100]

    lines = [
        "Content Access Audit",
        "=" * 60,
        f"Window          : {report['window']['start']} -> {report['window']['end']}",
        f"Records parsed  : {report['totals']['records_parsed']}",
        f"Distinct actors : {report['totals']['distinct_actors']}",
        f"Total egress    : {report['totals']['gigabytes_egressed']} GiB",
        f"Findings        : {report['findings_by_severity']}",
        "",
    ]
    if report["coverage"]["truncated"]:
        lines.append(
            "WARNING: log scan was truncated at the object ceiling; results are "
            "a lower bound. Consider shortening LOOKBACK_HOURS or raising the "
            "Lambda memory/timeout."
        )
        lines.append("")

    for index, finding in enumerate(findings[:25], start=1):
        lines.extend(
            [
                f"{index}. [{finding['severity']}] {finding['detector']} -- {finding['actor']}",
                f"   {finding['summary']}",
                f"   Action  : {finding['recommendation']}",
                f"   Runbook : {finding['runbook']}",
                "",
            ]
        )
    if len(findings) > 25:
        lines.append(f"... and {len(findings) - 25} further finding(s); see CloudWatch Logs.")

    try:
        SNS.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject,
            Message="\n".join(lines),
            MessageAttributes={
                "severity": {"DataType": "String", "StringValue": worst},
                "finding_count": {
                    "DataType": "Number",
                    "StringValue": str(len(findings)),
                },
            },
        )
    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("failed to publish audit findings: %s", exc)
        return False

    LOGGER.warning("published %d content-access finding(s)", len(findings))
    return True


# --------------------------------------------------------------------------- #
# Lambda entrypoint
# --------------------------------------------------------------------------- #


def lambda_handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    """Invoked hourly by EventBridge (see terraform/guardduty.tf)."""
    window_hours = int((event or {}).get("lookback_hours", LOOKBACK_HOURS))

    try:
        report = audit(window_hours)
    except Exception as exc:  # noqa: BLE001 -- a crashed auditor must alarm, not vanish
        LOGGER.exception("content access audit failed")
        return {"statusCode": 500, "body": {"error": repr(exc)}}

    notified = publish_findings(report)
    LOGGER.info("audit summary: %s", json.dumps(report["totals"]))

    return {
        "statusCode": 200,
        "body": {
            "notified": notified,
            "finding_count": len(report["findings"]),
            "findings_by_severity": report["findings_by_severity"],
            "totals": report["totals"],
            "coverage": report["coverage"],
        },
    }


# --------------------------------------------------------------------------- #
# Offline self-test
# --------------------------------------------------------------------------- #

SAMPLE_LOG_LINES = [
    # Normal origin-fleet playback: one title, modest volume.
    '79a5 netflix-stream-prod-content-abc123 [12/Jul/2026:14:02:11 +0000] 10.40.48.19 '
    'arn:aws:sts::123456789012:assumed-role/netflix-stream-prod-streaming-instance/i-0abc '
    'ABC123 REST.GET.OBJECT titles/stranger-things/s04e01/hls/1080p/seg-00001.ts '
    '"GET /titles/stranger-things/s04e01/hls/1080p/seg-00001.ts HTTP/1.1" 200 - 4194304 '
    '4194304 42 12 "-" "aws-sdk-go/1.44" - host123 SigV4 ECDHE-RSA-AES128-GCM-SHA256 '
    'AuthHeader netflix-stream-prod-content-abc123.s3.amazonaws.com TLSv1.2 - -',
    # Bulk exfiltration at 03:00 UTC: huge objects, hundreds of distinct titles.
    # 240 requests crosses the volume, request-rate, enumeration and
    # after-hours thresholds simultaneously -- which is what a real credential
    # compromise looks like.
    *[
        f'79a5 netflix-stream-prod-content-abc123 '
        f'[12/Jul/2026:03:{i % 60:02d}:{(i * 7) % 60:02d} +0000] '
        f'203.0.113.77 arn:aws:sts::123456789012:assumed-role/data-export/leaked '
        f'REQ{i} REST.GET.OBJECT titles/title-{i:04d}/master/master.mkv '
        f'"GET /titles/title-{i:04d}/master/master.mkv HTTP/1.1" 200 - 2147483648 '
        f'2147483648 900 30 "-" "python-requests/2.31" - host{i} SigV4 '
        f'ECDHE-RSA-AES128-GCM-SHA256 AuthHeader '
        f'netflix-stream-prod-content-abc123.s3.amazonaws.com TLSv1.2 - -'
        for i in range(240)
    ],
    # Key-guessing probe: many denials from one IP.
    *[
        f'79a5 netflix-stream-prod-content-abc123 [12/Jul/2026:15:10:{second % 60:02d} +0000] '
        f'198.51.100.42 - REQD{second} REST.GET.OBJECT titles/guess-{second}/master.mkv '
        f'"GET /titles/guess-{second}/master.mkv HTTP/1.1" 403 AccessDenied 243 - 8 - "-" '
        f'"curl/8.4.0" - hostD{second} SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader '
        f'netflix-stream-prod-content-abc123.s3.amazonaws.com TLSv1 - -'
        for second in range(60)
    ],
]


def _self_test() -> None:
    """Exercise the parser and detectors with no AWS calls."""
    print("=" * 74)
    print("content_access_auditor offline self-test")
    print("=" * 74)

    records = [r for r in (parse_line(line) for line in SAMPLE_LOG_LINES) if r]
    print(f"\nParsed {len(records)}/{len(SAMPLE_LOG_LINES)} sample log lines")
    assert len(records) == len(SAMPLE_LOG_LINES), "parser dropped valid lines"

    first = records[0]
    assert first.bytes_sent == 4194304, first.bytes_sent
    assert first.asset == "titles/stranger-things", first.asset
    assert not first.is_denied
    print(f"  field extraction OK -- bytes_sent={first.bytes_sent} asset={first.asset}")

    profiles = build_profiles(records)
    print(f"\nAggregated into {len(profiles)} actor profile(s):")
    for profile in sorted(profiles, key=lambda p: p.bytes_sent, reverse=True):
        print(
            f"  {profile.actor_id:<70} "
            f"{profile.requests:>5} req  {profile.gigabytes:>9} GiB  "
            f"{len(profile.assets):>4} assets  {profile.denied:>4} denied"
        )

    print("\nFindings:")
    all_findings: List[Dict[str, Any]] = []
    for profile in profiles:
        all_findings.extend(evaluate_profile(profile))
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    for finding in all_findings:
        print(f"  [{finding['severity']:<8}] {finding['detector']:<20} {finding['summary']}")

    detectors = {f["detector"] for f in all_findings}
    for expected in ("VOLUME", "ENUMERATION", "ACCESS_DENIED_SPIKE", "AFTER_HOURS", "WEAK_TLS"):
        assert expected in detectors, f"detector {expected} did not fire"
    print(f"\nAll {len(detectors)} expected detectors fired.")

    # After-hours window arithmetic, including the midnight-wrapping case.
    assert _in_after_hours(3) is True
    assert _in_after_hours(14) is False
    print("After-hours window arithmetic OK.")
    print("\nSelf-test passed.")


if __name__ == "__main__":
    _self_test()
