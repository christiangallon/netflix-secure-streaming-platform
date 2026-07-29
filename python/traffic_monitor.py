"""
traffic_monitor.py
==================

Streaming traffic surge and abuse detector.

Runs every 5 minutes (EventBridge schedule, see terraform/guardduty.tf) and
answers a single operational question that a static CloudWatch alarm cannot:

    "Is this traffic spike a launch-night audience, or is it an attack?"

The distinction matters because the correct response is opposite in each case.
For organic demand you add capacity. For abuse you shed load — adding capacity
just pays the attacker's bill.

Signals collected (via a single ``GetMetricData`` call so every series shares an
identical time window):

    request_count      AWS/ApplicationELB RequestCount
    error_4xx / 5xx    ELB and target error counts
    p95_latency        TargetResponseTime p95
    healthy_hosts      HealthyHostCount
    asg_in_service     GroupInServiceInstances
    waf_blocked        AWS/WAFV2 BlockedRequests
    active_connections ActiveConnectionCount

Classification
--------------
    SURGE     high traffic, normal error rate, latency rising  -> scale out
    ABUSE     high error rate and/or heavy WAF blocking        -> shed load
    DEGRADED  normal traffic but bad latency / unhealthy hosts -> investigate
    HEALTHY   nothing to do

Only ``SURGE`` triggers the emergency scale-out policy, and only when the ASG is
not already at max capacity. ``ABUSE`` deliberately does **not** scale out.

Environment
-----------
SNS_TOPIC_ARN             (required)
ALB_ARN_SUFFIX            (required) e.g. app/my-alb/50dc6c495c0c9188
TARGET_GROUP_SUFFIX       (required) e.g. targetgroup/my-tg/73e2d6bc24d8a067
ASG_NAME                  (required)
WEB_ACL_NAME              optional, enables the WAF signal
SCALE_OUT_POLICY_ARN      optional, enables automatic emergency scale-out
METRIC_NAMESPACE          default "netflix-stream/streaming"
LOOKBACK_MINUTES          default "30"
ERROR_RATE_THRESHOLD      default "5.0"  (percent)
P95_LATENCY_THRESHOLD_MS  default "1500"
SURGE_MULTIPLIER          default "3.0"  (current vs. baseline request rate)
DRY_RUN                   "true" | "false"
LOG_LEVEL                 default "INFO"
"""

from __future__ import annotations

import json
import logging
import os
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logger = logging.getLogger()
logger.setLevel(LOG_LEVEL)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
ALB_ARN_SUFFIX = os.environ.get("ALB_ARN_SUFFIX", "")
TARGET_GROUP_SUFFIX = os.environ.get("TARGET_GROUP_SUFFIX", "")
ASG_NAME = os.environ.get("ASG_NAME", "")
WEB_ACL_NAME = os.environ.get("WEB_ACL_NAME", "")
SCALE_OUT_POLICY_ARN = os.environ.get("SCALE_OUT_POLICY_ARN", "")
METRIC_NAMESPACE = os.environ.get("METRIC_NAMESPACE", "netflix-stream/streaming")

LOOKBACK_MINUTES = int(os.environ.get("LOOKBACK_MINUTES", "30"))
ERROR_RATE_THRESHOLD = float(os.environ.get("ERROR_RATE_THRESHOLD", "5.0"))
P95_LATENCY_THRESHOLD_MS = float(os.environ.get("P95_LATENCY_THRESHOLD_MS", "1500"))
SURGE_MULTIPLIER = float(os.environ.get("SURGE_MULTIPLIER", "3.0"))
WAF_BLOCK_RATIO_THRESHOLD = float(os.environ.get("WAF_BLOCK_RATIO_THRESHOLD", "10.0"))
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"

PERIOD_SECONDS = 300
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

_BOTO_CONFIG = Config(
    retries={"max_attempts": 4, "mode": "standard"},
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


cloudwatch = _LazyClient("cloudwatch")
autoscaling = _LazyClient("autoscaling")
sns = _LazyClient("sns")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Series:
    """One CloudWatch metric time series, oldest datapoint first."""

    label: str
    values: list[float] = field(default_factory=list)

    @property
    def latest(self) -> float:
        return self.values[-1] if self.values else 0.0

    @property
    def total(self) -> float:
        return sum(self.values)

    @property
    def mean(self) -> float:
        return statistics.fmean(self.values) if self.values else 0.0

    def baseline(self, exclude_last: int = 2) -> float:
        """Mean of the series excluding the most recent datapoints.

        The current spike must not be allowed to inflate the baseline it is
        being compared against, so the trailing points are dropped.
        """
        window = self.values[:-exclude_last] if len(self.values) > exclude_last else []
        return statistics.fmean(window) if window else 0.0

    def trend_pct(self) -> float:
        """Percentage change of the latest point versus the baseline."""
        base = self.baseline()
        if base <= 0:
            return 0.0
        return ((self.latest - base) / base) * 100.0


@dataclass
class TrafficSnapshot:
    """Everything the classifier needs, in one place."""

    request_count: Series
    error_4xx: Series
    error_5xx: Series
    target_5xx: Series
    p95_latency: Series
    healthy_hosts: Series
    asg_in_service: Series
    active_connections: Series
    waf_blocked: Series

    # ---- derived metrics -------------------------------------------------

    @property
    def error_rate_pct(self) -> float:
        """4xx + 5xx as a percentage of requests in the latest period."""
        requests = self.request_count.latest
        if requests < 50:
            # Below this volume the percentage is statistically meaningless and
            # would produce constant false positives at 3am.
            return 0.0
        errors = self.error_4xx.latest + self.error_5xx.latest + self.target_5xx.latest
        return (errors / requests) * 100.0

    @property
    def p95_latency_ms(self) -> float:
        return self.p95_latency.latest * 1000.0

    @property
    def waf_block_ratio_pct(self) -> float:
        total = self.request_count.latest + self.waf_blocked.latest
        if total <= 0:
            return 0.0
        return (self.waf_blocked.latest / total) * 100.0

    @property
    def requests_per_host(self) -> float:
        hosts = max(self.healthy_hosts.latest, 1.0)
        return self.request_count.latest / hosts


# ---------------------------------------------------------------------------
# Metric collection
# ---------------------------------------------------------------------------


def _metric_query(
    query_id: str,
    namespace: str,
    metric_name: str,
    dimensions: dict[str, str],
    stat: str = "Sum",
) -> dict[str, Any]:
    return {
        "Id": query_id,
        "MetricStat": {
            "Metric": {
                "Namespace": namespace,
                "MetricName": metric_name,
                "Dimensions": [
                    {"Name": name, "Value": value}
                    for name, value in dimensions.items()
                ],
            },
            "Period": PERIOD_SECONDS,
            "Stat": stat,
        },
        "ReturnData": True,
    }


def _build_queries() -> list[dict[str, Any]]:
    alb_dims = {"LoadBalancer": ALB_ARN_SUFFIX}
    tg_dims = {"LoadBalancer": ALB_ARN_SUFFIX, "TargetGroup": TARGET_GROUP_SUFFIX}

    queries = [
        _metric_query("requests", "AWS/ApplicationELB", "RequestCount", alb_dims),
        _metric_query("elb4xx", "AWS/ApplicationELB", "HTTPCode_ELB_4XX_Count", alb_dims),
        _metric_query("elb5xx", "AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", alb_dims),
        _metric_query(
            "target5xx", "AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", tg_dims
        ),
        _metric_query(
            "latency", "AWS/ApplicationELB", "TargetResponseTime", tg_dims, stat="p95"
        ),
        _metric_query(
            "healthy", "AWS/ApplicationELB", "HealthyHostCount", tg_dims, stat="Average"
        ),
        _metric_query(
            "connections",
            "AWS/ApplicationELB",
            "ActiveConnectionCount",
            alb_dims,
            stat="Sum",
        ),
        _metric_query(
            "asg",
            "AWS/AutoScaling",
            "GroupInServiceInstances",
            {"AutoScalingGroupName": ASG_NAME},
            stat="Average",
        ),
    ]

    if WEB_ACL_NAME:
        queries.append(
            _metric_query(
                "wafblocked",
                "AWS/WAFV2",
                "BlockedRequests",
                {"WebACL": WEB_ACL_NAME, "Region": AWS_REGION, "Rule": "ALL"},
            )
        )

    return queries


def collect_snapshot() -> TrafficSnapshot:
    """Fetch every signal in one GetMetricData call."""
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = end - timedelta(minutes=LOOKBACK_MINUTES)

    logger.info(
        "Collecting metrics from %s to %s (period=%ss)",
        start.isoformat(),
        end.isoformat(),
        PERIOD_SECONDS,
    )

    response = cloudwatch.get_metric_data(
        MetricDataQueries=_build_queries(),
        StartTime=start,
        EndTime=end,
        # Oldest first, so `latest` is genuinely the newest datapoint.
        ScanBy="TimestampAscending",
    )

    series: dict[str, Series] = {}
    for result in response.get("MetricDataResults", []):
        series[result["Id"]] = Series(
            label=result.get("Label", result["Id"]),
            values=[float(v) for v in result.get("Values", [])],
        )

    def get(key: str) -> Series:
        return series.get(key, Series(label=key))

    return TrafficSnapshot(
        request_count=get("requests"),
        error_4xx=get("elb4xx"),
        error_5xx=get("elb5xx"),
        target_5xx=get("target5xx"),
        p95_latency=get("latency"),
        healthy_hosts=get("healthy"),
        asg_in_service=get("asg"),
        active_connections=get("connections"),
        waf_blocked=get("wafblocked"),
    )


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def classify(snapshot: TrafficSnapshot) -> tuple[str, list[str]]:
    """Return ``(state, reasons)`` where state is SURGE/ABUSE/DEGRADED/HEALTHY."""
    reasons: list[str] = []

    error_rate = snapshot.error_rate_pct
    latency_ms = snapshot.p95_latency_ms
    waf_ratio = snapshot.waf_block_ratio_pct
    request_trend = snapshot.request_count.trend_pct()
    baseline = snapshot.request_count.baseline()
    current = snapshot.request_count.latest

    traffic_spike = baseline > 0 and current >= baseline * SURGE_MULTIPLIER

    # --- abuse indicators ---------------------------------------------------
    abuse_signals = 0

    if error_rate > ERROR_RATE_THRESHOLD:
        abuse_signals += 1
        reasons.append(
            f"error rate {error_rate:.1f}% exceeds {ERROR_RATE_THRESHOLD:.1f}% threshold"
        )

    if waf_ratio > WAF_BLOCK_RATIO_THRESHOLD:
        abuse_signals += 1
        reasons.append(
            f"WAF is blocking {waf_ratio:.1f}% of inbound requests "
            f"({snapshot.waf_blocked.latest:.0f} blocks in the last period)"
        )

    # A flood characteristically drives 4xx far harder than 5xx: the WAF and the
    # auth layer reject it before it ever reaches application code.
    if snapshot.error_4xx.latest > 0 and snapshot.request_count.latest > 100:
        four_xx_share = (snapshot.error_4xx.latest / snapshot.request_count.latest) * 100
        if four_xx_share > 25:
            abuse_signals += 1
            reasons.append(
                f"{four_xx_share:.1f}% of requests are 4xx — probable credential "
                "stuffing, token replay, or scraping"
            )

    if abuse_signals >= 1 and traffic_spike:
        reasons.insert(
            0,
            f"traffic is {current / max(baseline, 1):.1f}x baseline "
            f"({current:.0f} vs {baseline:.0f} req/period) with abuse indicators present",
        )
        return "ABUSE", reasons

    if abuse_signals >= 2:
        return "ABUSE", reasons

    # --- organic surge -----------------------------------------------------
    if traffic_spike:
        reasons.insert(
            0,
            f"traffic is {current / max(baseline, 1):.1f}x baseline "
            f"({current:.0f} vs {baseline:.0f} req/period), error rate normal "
            f"at {error_rate:.1f}%",
        )
        reasons.append(
            f"{snapshot.requests_per_host:.0f} requests per healthy host "
            f"across {snapshot.healthy_hosts.latest:.0f} host(s)"
        )
        if latency_ms > P95_LATENCY_THRESHOLD_MS:
            reasons.append(
                f"p95 latency {latency_ms:.0f}ms already above the "
                f"{P95_LATENCY_THRESHOLD_MS:.0f}ms rebuffer threshold"
            )
        return "SURGE", reasons

    # --- degradation without a traffic spike -------------------------------
    if latency_ms > P95_LATENCY_THRESHOLD_MS:
        reasons.append(
            f"p95 latency {latency_ms:.0f}ms exceeds "
            f"{P95_LATENCY_THRESHOLD_MS:.0f}ms at normal traffic volume"
        )
        return "DEGRADED", reasons

    if snapshot.target_5xx.latest > 0 and error_rate > 1.0:
        reasons.append(
            f"origin is returning 5xx ({snapshot.target_5xx.latest:.0f} in the "
            f"last period) at normal traffic volume"
        )
        return "DEGRADED", reasons

    if snapshot.healthy_hosts.values and snapshot.healthy_hosts.latest < 1:
        reasons.append("no healthy targets registered behind the load balancer")
        return "DEGRADED", reasons

    reasons.append(
        f"nominal: {current:.0f} req/period, {error_rate:.1f}% errors, "
        f"p95 {latency_ms:.0f}ms, request trend {request_trend:+.1f}%"
    )
    return "HEALTHY", reasons


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------


def _asg_capacity() -> tuple[int, int, int]:
    """Return ``(desired, min, max)`` for the origin ASG."""
    if not ASG_NAME:
        return (0, 0, 0)
    try:
        response = autoscaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[ASG_NAME]
        )
        groups = response.get("AutoScalingGroups", [])
        if not groups:
            logger.warning("ASG %s not found", ASG_NAME)
            return (0, 0, 0)
        group = groups[0]
        return (
            int(group["DesiredCapacity"]),
            int(group["MinSize"]),
            int(group["MaxSize"]),
        )
    except ClientError as exc:
        logger.error("describe_auto_scaling_groups failed: %s", exc)
        return (0, 0, 0)


def trigger_scale_out(snapshot: TrafficSnapshot) -> dict[str, Any]:
    """Execute the emergency step-scaling policy, if it is safe and useful."""
    desired, minimum, maximum = _asg_capacity()

    if not SCALE_OUT_POLICY_ARN:
        return {"executed": False, "reason": "SCALE_OUT_POLICY_ARN not configured"}

    if maximum and desired >= maximum:
        return {
            "executed": False,
            "reason": (
                f"ASG already at max capacity ({desired}/{maximum}); "
                "raise max_size or shed load — see runbook 2.3"
            ),
            "desired": desired,
            "max": maximum,
        }

    if DRY_RUN:
        logger.info("[DRY_RUN] would execute %s", SCALE_OUT_POLICY_ARN)
        return {"executed": False, "reason": "dry run", "desired": desired}

    # MetricValue/BreachThreshold tell the step policy which adjustment tier to
    # use. Passing the observed requests-per-host against the target lets the
    # policy pick +50% or +100% appropriately.
    metric_value = snapshot.requests_per_host
    breach_threshold = 8000.0

    try:
        autoscaling.execute_policy(
            AutoScalingGroupName=ASG_NAME,
            PolicyName=SCALE_OUT_POLICY_ARN.rsplit("/", 1)[-1],
            HonorCooldown=False,
            MetricValue=metric_value,
            BreachThreshold=breach_threshold,
        )
    except ClientError as exc:
        logger.error("execute_policy failed: %s", exc)
        return {"executed": False, "reason": str(exc)}

    logger.info(
        "Emergency scale-out executed (metric_value=%.0f, threshold=%.0f, desired=%s/%s)",
        metric_value,
        breach_threshold,
        desired,
        maximum,
    )
    return {
        "executed": True,
        "metric_value": metric_value,
        "desired_before": desired,
        "max": maximum,
    }


def publish_custom_metrics(snapshot: TrafficSnapshot, state: str) -> None:
    """Emit derived metrics so they can be alarmed on and graphed."""
    state_code = {"HEALTHY": 0, "SURGE": 1, "DEGRADED": 2, "ABUSE": 3}[state]

    metric_data = [
        {
            "MetricName": "ErrorRatePercent",
            "Value": snapshot.error_rate_pct,
            "Unit": "Percent",
        },
        {
            "MetricName": "P95LatencyMilliseconds",
            "Value": snapshot.p95_latency_ms,
            "Unit": "Milliseconds",
        },
        {
            "MetricName": "RequestsPerHealthyHost",
            "Value": snapshot.requests_per_host,
            "Unit": "Count",
        },
        {
            "MetricName": "WafBlockRatioPercent",
            "Value": snapshot.waf_block_ratio_pct,
            "Unit": "Percent",
        },
        {
            "MetricName": "TrafficState",
            "Value": float(state_code),
            "Unit": "None",
        },
    ]

    if DRY_RUN:
        logger.info("[DRY_RUN] would publish %s custom metrics", len(metric_data))
        return

    try:
        cloudwatch.put_metric_data(Namespace=METRIC_NAMESPACE, MetricData=metric_data)
    except ClientError as exc:
        logger.error("put_metric_data failed: %s", exc)


def _build_report(
    state: str,
    reasons: list[str],
    snapshot: TrafficSnapshot,
    action: dict[str, Any] | None,
) -> str:
    guidance = {
        "SURGE": (
            "Organic demand. Confirm scale-out is progressing and that the ASG "
            "and HPA have headroom. Runbook 2.1."
        ),
        "ABUSE": (
            "Abusive traffic. Do NOT scale out — that pays the attacker's bill. "
            "Tighten the WAF rate limit, add offenders to the blocklist IP set, "
            "and consider geo restriction. Runbook 3.1."
        ),
        "DEGRADED": (
            "Traffic is normal but the platform is unhealthy. Check origin "
            "health, Aurora latency and recent deployments. Runbook 3.3."
        ),
        "HEALTHY": "No action required.",
    }[state]

    lines = [
        f"STREAMING TRAFFIC ASSESSMENT — {state}",
        "",
        "Observations:",
    ]
    lines += [f"  - {reason}" for reason in reasons]

    desired, minimum, maximum = _asg_capacity()

    lines += [
        "",
        "Current metrics (latest 5-minute period):",
        f"  requests            : {snapshot.request_count.latest:.0f}",
        f"  baseline requests   : {snapshot.request_count.baseline():.0f}",
        f"  4xx / 5xx           : {snapshot.error_4xx.latest:.0f} / "
        f"{snapshot.error_5xx.latest + snapshot.target_5xx.latest:.0f}",
        f"  error rate          : {snapshot.error_rate_pct:.2f}%",
        f"  p95 latency         : {snapshot.p95_latency_ms:.0f} ms",
        f"  healthy hosts       : {snapshot.healthy_hosts.latest:.0f}",
        f"  requests per host   : {snapshot.requests_per_host:.0f}",
        f"  active connections  : {snapshot.active_connections.latest:.0f}",
        f"  WAF blocked         : {snapshot.waf_blocked.latest:.0f} "
        f"({snapshot.waf_block_ratio_pct:.1f}% of inbound)",
        f"  ASG capacity        : {desired} desired (min {minimum} / max {maximum})",
        "",
        f"Guidance: {guidance}",
    ]

    if action is not None:
        lines += [
            "",
            "Automated action:",
            f"  executed: {action.get('executed')}",
            f"  detail  : {action.get('reason', 'emergency scale-out policy invoked')}",
        ]

    return "\n".join(lines)


def _publish(subject: str, message: str) -> None:
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN unset; skipping publish")
        return
    if DRY_RUN:
        logger.info("[DRY_RUN] would publish SNS alert: %s", subject)
        return
    try:
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)
    except ClientError as exc:
        logger.error("SNS publish failed: %s", exc)


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """Lambda entry point. ``event`` is unused (EventBridge schedule)."""
    for name, value in (
        ("ALB_ARN_SUFFIX", ALB_ARN_SUFFIX),
        ("TARGET_GROUP_SUFFIX", TARGET_GROUP_SUFFIX),
        ("ASG_NAME", ASG_NAME),
    ):
        if not value:
            raise RuntimeError(f"{name} environment variable is required")

    snapshot = collect_snapshot()
    state, reasons = classify(snapshot)

    logger.info("Traffic state: %s", state)
    for reason in reasons:
        logger.info("  reason: %s", reason)

    publish_custom_metrics(snapshot, state)

    action: dict[str, Any] | None = None
    if state == "SURGE":
        action = trigger_scale_out(snapshot)

    report = _build_report(state, reasons, snapshot, action)

    # HEALTHY is logged but never paged — alert fatigue is a security risk.
    if state != "HEALTHY":
        _publish(f"[{state}] Streaming traffic assessment", report)
    else:
        logger.debug(report)

    return {
        "statusCode": 200,
        "body": {
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "state": state,
            "reasons": reasons,
            "metrics": {
                "requests": snapshot.request_count.latest,
                "baseline_requests": snapshot.request_count.baseline(),
                "error_rate_pct": round(snapshot.error_rate_pct, 3),
                "p95_latency_ms": round(snapshot.p95_latency_ms, 1),
                "healthy_hosts": snapshot.healthy_hosts.latest,
                "requests_per_host": round(snapshot.requests_per_host, 1),
                "waf_block_ratio_pct": round(snapshot.waf_block_ratio_pct, 3),
            },
            "action": action,
            "dry_run": DRY_RUN,
        },
    }


# ---------------------------------------------------------------------------
# Local test of the classifier (no AWS calls)
#
#   python traffic_monitor.py
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=LOG_LEVEL)

    def _snapshot(**kwargs: list[float]) -> TrafficSnapshot:
        def s(key: str, default: list[float]) -> Series:
            return Series(label=key, values=kwargs.get(key, default))

        return TrafficSnapshot(
            request_count=s("request_count", [1000] * 6),
            error_4xx=s("error_4xx", [5] * 6),
            error_5xx=s("error_5xx", [0] * 6),
            target_5xx=s("target_5xx", [0] * 6),
            p95_latency=s("p95_latency", [0.4] * 6),
            healthy_hosts=s("healthy_hosts", [3] * 6),
            asg_in_service=s("asg_in_service", [3] * 6),
            active_connections=s("active_connections", [500] * 6),
            waf_blocked=s("waf_blocked", [0] * 6),
        )

    scenarios = {
        "steady state": _snapshot(),
        "launch-night surge": _snapshot(
            request_count=[1000, 1000, 1100, 1200, 3000, 9000],
            p95_latency=[0.4, 0.4, 0.5, 0.7, 1.2, 1.8],
            healthy_hosts=[3, 3, 3, 4, 5, 6],
        ),
        "credential stuffing": _snapshot(
            request_count=[1000, 1000, 1050, 1100, 4000, 12000],
            error_4xx=[5, 5, 10, 40, 2500, 9000],
            waf_blocked=[0, 0, 20, 500, 6000, 20000],
        ),
        "origin degradation": _snapshot(
            p95_latency=[0.4, 0.5, 0.9, 1.4, 2.1, 2.6],
            target_5xx=[0, 0, 2, 8, 30, 90],
            error_5xx=[0, 0, 1, 4, 12, 40],
        ),
    }

    for name, snap in scenarios.items():
        result_state, result_reasons = classify(snap)
        print(f"\n=== {name} -> {result_state} ===")
        for r in result_reasons:
            print(f"  - {r}")
    print()
    print(json.dumps({"scenarios_evaluated": len(scenarios)}, indent=2))
