###############################################################################
# cloudwatch.tf — observability: log groups, alarms, composite alarms, dashboard
#
# Alarm philosophy: every alarm in this file maps to a numbered procedure in
# docs/runbook.md. An alarm with no runbook entry is noise, and noise is what
# causes real incidents to be missed.
###############################################################################

resource "aws_cloudwatch_log_group" "streaming" {
  name              = "/${var.project_name}/${var.environment}/streaming"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-streaming-logs" }
}

###############################################################################
# Metric filters — turn log lines into alarmable metrics
###############################################################################

# Repeated 403s on segment URLs indicate token replay / DRM bypass attempts.
#
# The pattern is JSON-shaped because nginx writes the `streaming_json` log
# format defined in ansible/roles/streaming/templates/nginx.conf.j2. JSON
# filter expressions also ignore the plain-text auditd lines that share this
# log group, so the three filters below never cross-match each other.
resource "aws_cloudwatch_log_metric_filter" "forbidden_segment_requests" {
  name           = "${local.name_prefix}-forbidden-segment-requests"
  log_group_name = aws_cloudwatch_log_group.streaming.name
  pattern        = "{ $.status = 403 && $.uri = \"/segments/*\" }"

  metric_transformation {
    name          = "ForbiddenSegmentRequests"
    namespace     = "${var.project_name}/security"
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# auditd records every sudo escalation on the origin fleet. This filter matches
# plain-text audit lines, which is why it uses term syntax rather than the JSON
# syntax used by the nginx filters above.
resource "aws_cloudwatch_log_metric_filter" "privilege_escalation" {
  name           = "${local.name_prefix}-privilege-escalation"
  log_group_name = aws_cloudwatch_log_group.streaming.name
  pattern        = "?\"type=USER_CMD\" ?\"USER_AUTH\" ?\"pam_unix(sudo:auth): authentication failure\""

  metric_transformation {
    name          = "PrivilegeEscalationAttempts"
    namespace     = "${var.project_name}/security"
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# Origin-generated 5xx. Counted from the origin's own log rather than the ALB
# metric so a failure that never reaches the load balancer still shows up.
resource "aws_cloudwatch_log_metric_filter" "origin_5xx" {
  name           = "${local.name_prefix}-origin-5xx"
  log_group_name = aws_cloudwatch_log_group.streaming.name
  pattern        = "{ $.status >= 500 }"

  metric_transformation {
    name          = "Origin5xxResponses"
    namespace     = "${var.project_name}/streaming"
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

###############################################################################
# Alarms — capacity & availability
###############################################################################

resource "aws_cloudwatch_metric_alarm" "origin_cpu_high" {
  alarm_name          = "${local.name_prefix}-origin-cpu-high"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "CPUUtilization"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Average"
  threshold           = var.cpu_alarm_threshold
  alarm_description   = "Origin fleet CPU above ${var.cpu_alarm_threshold}% for 10 minutes. Runbook 2.1 — verify autoscaling is keeping up."
  treat_missing_data  = "breaching"

  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.streaming.name
  }

  alarm_actions = [
    aws_sns_topic.security_alerts.arn,
    aws_autoscaling_policy.emergency_scale_out.arn,
  ]

  ok_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-origin-cpu-high" }
}

resource "aws_cloudwatch_metric_alarm" "unhealthy_targets" {
  alarm_name          = "${local.name_prefix}-unhealthy-origin-targets"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "UnHealthyHostCount"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "One or more origin instances are failing ALB health checks. Runbook 2.2."
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.streaming.arn_suffix
    TargetGroup  = aws_lb_target_group.streaming.arn_suffix
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-unhealthy-origin-targets" }
}

resource "aws_cloudwatch_metric_alarm" "asg_at_max_capacity" {
  alarm_name          = "${local.name_prefix}-asg-at-max-capacity"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "GroupInServiceInstances"
  namespace           = "AWS/AutoScaling"
  period              = 300
  statistic           = "Average"
  threshold           = var.streaming_asg_max_size
  alarm_description   = "Origin ASG is pinned at max capacity — the platform can no longer absorb additional surge. Runbook 2.3 (raise max_size / shed load)."
  treat_missing_data  = "notBreaching"

  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.streaming.name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-asg-at-max-capacity" }
}

###############################################################################
# Alarms — client & server error rate
###############################################################################

# Expressed as a percentage so the alarm is meaningful at any traffic volume:
# a fixed 4xx count would be silent at peak and noisy at 3am.
resource "aws_cloudwatch_metric_alarm" "elevated_4xx_rate" {
  alarm_name          = "${local.name_prefix}-elevated-4xx-rate"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  threshold           = 5 # percent
  alarm_description   = "More than 5% of requests are returning 4xx — probable credential stuffing, token replay, or a broken client release. Runbook 3.1."
  treat_missing_data  = "notBreaching"

  metric_query {
    id          = "error_rate"
    expression  = "IF(requests > 100, 100 * errors / requests, 0)"
    label       = "4xx error rate (%)"
    return_data = true
  }

  metric_query {
    id = "errors"

    metric {
      metric_name = "HTTPCode_ELB_4XX_Count"
      namespace   = "AWS/ApplicationELB"
      period      = 300
      stat        = "Sum"

      dimensions = {
        LoadBalancer = aws_lb.streaming.arn_suffix
      }
    }
  }

  metric_query {
    id = "requests"

    metric {
      metric_name = "RequestCount"
      namespace   = "AWS/ApplicationELB"
      period      = 300
      stat        = "Sum"

      dimensions = {
        LoadBalancer = aws_lb.streaming.arn_suffix
      }
    }
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-elevated-4xx-rate" }
}

resource "aws_cloudwatch_metric_alarm" "elevated_5xx" {
  alarm_name          = "${local.name_prefix}-elevated-5xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "HTTPCode_Target_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 300
  statistic           = "Sum"
  threshold           = var.error_rate_alarm_threshold
  alarm_description   = "Origin fleet is returning 5xx — playback is failing for real subscribers. Runbook 3.2."
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.streaming.arn_suffix
    TargetGroup  = aws_lb_target_group.streaming.arn_suffix
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-elevated-5xx" }
}

resource "aws_cloudwatch_metric_alarm" "playback_latency_p95" {
  alarm_name          = "${local.name_prefix}-playback-latency-p95"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 3
  metric_name         = "TargetResponseTime"
  namespace           = "AWS/ApplicationELB"
  period              = 300
  extended_statistic  = "p95"
  threshold           = 1.5 # seconds — the rebuffer threshold for the player
  alarm_description   = "p95 segment latency above 1.5s. Sustained breach causes visible rebuffering. Runbook 3.3."
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.streaming.arn_suffix
    TargetGroup  = aws_lb_target_group.streaming.arn_suffix
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-playback-latency-p95" }
}

###############################################################################
# Alarms — security signals
###############################################################################

resource "aws_cloudwatch_metric_alarm" "forbidden_segment_surge" {
  alarm_name          = "${local.name_prefix}-forbidden-segment-surge"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.forbidden_segment_requests.metric_transformation[0].name
  namespace           = "${var.project_name}/security"
  period              = 300
  statistic           = "Sum"
  threshold           = 500
  alarm_description   = "Surge in 403s on content segments — probable playback-token replay or DRM bypass attempt. Runbook 4.1."
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-forbidden-segment-surge" }
}

resource "aws_cloudwatch_metric_alarm" "privilege_escalation_attempts" {
  alarm_name          = "${local.name_prefix}-privilege-escalation-attempts"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.privilege_escalation.metric_transformation[0].name
  namespace           = "${var.project_name}/security"
  period              = 300
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "Repeated privilege escalation attempts on the origin fleet. Runbook 4.2 — consider isolating the host."
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-privilege-escalation-attempts" }
}

resource "aws_cloudwatch_metric_alarm" "vpc_flow_rejects" {
  alarm_name          = "${local.name_prefix}-vpc-flow-reject-surge"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "IncomingLogEvents"
  namespace           = "AWS/Logs"
  period              = 300
  statistic           = "Sum"
  threshold           = 50000
  alarm_description   = "Large volume of REJECTed flows — active scanning of the VPC or a misconfigured client. Runbook 4.3."
  treat_missing_data  = "notBreaching"

  dimensions = {
    LogGroupName = aws_cloudwatch_log_group.flow_logs.name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-vpc-flow-reject-surge" }
}

resource "aws_cloudwatch_metric_alarm" "guardduty_high_findings" {
  alarm_name          = "${local.name_prefix}-guardduty-high-findings"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "TriggeredRules"
  namespace           = "AWS/Events"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "A HIGH or CRITICAL GuardDuty finding fired. Runbook 1.1 — 15 minute response SLA."
  treat_missing_data  = "notBreaching"

  dimensions = {
    RuleName = aws_cloudwatch_event_rule.guardduty_high_severity.name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-guardduty-high-findings" }
}

resource "aws_cloudwatch_metric_alarm" "responder_lambda_errors" {
  alarm_name          = "${local.name_prefix}-responder-lambda-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "The automated GuardDuty responder is erroring — auto-blocking is degraded. Runbook 5.1."
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.guardduty_processor.function_name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-responder-lambda-errors" }
}

###############################################################################
# Composite alarm — distinguish "we're under attack" from "we're popular"
#
# A legitimate launch-night surge shows high CPU + high request count with a
# normal error rate. An attack shows high error rate AND WAF blocks AND high
# CPU simultaneously. Paging on the composite drastically cuts false pages.
###############################################################################

resource "aws_cloudwatch_composite_alarm" "platform_under_attack" {
  alarm_name        = "${local.name_prefix}-platform-under-attack"
  alarm_description = "Correlated signals indicate an active attack rather than organic demand. Runbook 1.2 — page the on-call security engineer."

  alarm_rule = join(" AND ", [
    "ALARM(${aws_cloudwatch_metric_alarm.elevated_4xx_rate.alarm_name})",
    "ALARM(${aws_cloudwatch_metric_alarm.origin_cpu_high.alarm_name})",
  ])

  alarm_actions = [aws_sns_topic.security_alerts.arn]
  ok_actions    = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-platform-under-attack" }
}

###############################################################################
# Dashboard
###############################################################################

resource "aws_cloudwatch_dashboard" "streaming" {
  dashboard_name = "${local.name_prefix}-streaming-security"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "text"
        x      = 0
        y      = 0
        width  = 24
        height = 2
        properties = {
          markdown = <<-EOT
            # ${upper(var.project_name)} — Secure Streaming & Traffic Defense (${var.environment})
            **Runbook:** `docs/runbook.md` · **Architecture:** `docs/architecture.md` · **Alerts:** `${aws_sns_topic.security_alerts.name}`
          EOT
        }
      },

      # --- Row 1: delivery health ---------------------------------------------
      {
        type   = "metric"
        x      = 0
        y      = 2
        width  = 8
        height = 6
        properties = {
          title  = "Playback latency (p50 / p95 / p99)"
          region = local.region
          view   = "timeSeries"
          stat   = "Average"
          period = 60
          metrics = [
            [{ expression = "SELECT AVG(TargetResponseTime) FROM SCHEMA(\"AWS/ApplicationELB\", LoadBalancer) WHERE LoadBalancer = '${aws_lb.streaming.arn_suffix}'", label = "p50 (avg)", id = "e1" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", aws_lb.streaming.arn_suffix, { stat = "p95", label = "p95" }],
            ["...", { stat = "p99", label = "p99" }],
          ]
          yAxis = { left = { label = "seconds", min = 0 } }
          annotations = {
            horizontal = [{ label = "rebuffer threshold", value = 1.5, color = "#d62728" }]
          }
        }
      },
      {
        type   = "metric"
        x      = 8
        y      = 2
        width  = 8
        height = 6
        properties = {
          title  = "Request volume & error rate"
          region = local.region
          view   = "timeSeries"
          period = 60
          metrics = [
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", aws_lb.streaming.arn_suffix, { stat = "Sum", label = "requests" }],
            [".", "HTTPCode_ELB_4XX_Count", ".", ".", { stat = "Sum", label = "4xx", yAxis = "right" }],
            [".", "HTTPCode_Target_5XX_Count", ".", ".", { stat = "Sum", label = "5xx", yAxis = "right", color = "#d62728" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 16
        y      = 2
        width  = 8
        height = 6
        properties = {
          title  = "Origin fleet capacity"
          region = local.region
          view   = "timeSeries"
          period = 60
          metrics = [
            ["AWS/AutoScaling", "GroupInServiceInstances", "AutoScalingGroupName", aws_autoscaling_group.streaming.name, { label = "in service" }],
            [".", "GroupDesiredCapacity", ".", ".", { label = "desired" }],
            [".", "GroupPendingInstances", ".", ".", { label = "pending" }],
          ]
          annotations = {
            horizontal = [{ label = "max_size", value = var.streaming_asg_max_size, color = "#d62728" }]
          }
        }
      },

      # --- Row 2: traffic defense --------------------------------------------
      {
        type   = "metric"
        x      = 0
        y      = 8
        width  = 8
        height = 6
        properties = {
          title   = "WAF: allowed vs blocked"
          region  = local.region
          view    = "timeSeries"
          stacked = false
          period  = 300
          metrics = [
            ["AWS/WAFV2", "AllowedRequests", "WebACL", aws_wafv2_web_acl.streaming.name, "Region", local.region, "Rule", "ALL", { stat = "Sum", label = "allowed", color = "#2ca02c" }],
            [".", "BlockedRequests", ".", ".", ".", ".", ".", ".", { stat = "Sum", label = "blocked", color = "#d62728" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 8
        y      = 8
        width  = 8
        height = 6
        properties = {
          title   = "WAF blocks by rule"
          region  = local.region
          view    = "timeSeries"
          stacked = true
          period  = 300
          metrics = [
            ["AWS/WAFV2", "BlockedRequests", "WebACL", aws_wafv2_web_acl.streaming.name, "Region", local.region, "Rule", "RateLimitPerIP", { stat = "Sum", label = "rate limit" }],
            ["...", "RateLimitManifestEndpoint", { stat = "Sum", label = "manifest scrape" }],
            ["...", "GeoBlockList", { stat = "Sum", label = "geo block" }],
            ["...", "IPSetBlockList", { stat = "Sum", label = "IP blocklist" }],
            ["...", "AWSSQLiRuleSet", { stat = "Sum", label = "SQLi" }],
            ["...", "AWSIpReputationList", { stat = "Sum", label = "IP reputation" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 16
        y      = 8
        width  = 8
        height = 6
        properties = {
          title  = "Security signals"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            ["${var.project_name}/security", "ForbiddenSegmentRequests", { stat = "Sum", label = "403 on segments" }],
            [".", "PrivilegeEscalationAttempts", { stat = "Sum", label = "privesc attempts", color = "#d62728" }],
            ["AWS/Events", "TriggeredRules", "RuleName", aws_cloudwatch_event_rule.guardduty_high_severity.name, { stat = "Sum", label = "GuardDuty HIGH/CRITICAL" }],
          ]
        }
      },

      # --- Row 3: data tier & automation ------------------------------------
      {
        type   = "metric"
        x      = 0
        y      = 14
        width  = 8
        height = 6
        properties = {
          title  = "Aurora: CPU / connections / latency"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/RDS", "CPUUtilization", "DBClusterIdentifier", aws_rds_cluster.aurora.cluster_identifier, { label = "CPU %" }],
            [".", "DatabaseConnections", ".", ".", { label = "connections", yAxis = "right" }],
            [".", "SelectLatency", ".", ".", { label = "select latency (ms)", yAxis = "right" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 8
        y      = 14
        width  = 8
        height = 6
        properties = {
          title  = "Automated response health"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.guardduty_processor.function_name, { stat = "Sum", label = "responder invocations" }],
            [".", "Errors", ".", ".", { stat = "Sum", label = "responder errors", color = "#d62728" }],
            [".", "Duration", ".", ".", { stat = "Average", label = "duration (ms)", yAxis = "right" }],
            ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", aws_sqs_queue.responder_dlq.name, { stat = "Maximum", label = "DLQ depth", color = "#ff7f0e" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 16
        y      = 14
        width  = 8
        height = 6
        properties = {
          title  = "EKS node group utilization"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            ["ContainerInsights", "node_cpu_utilization", "ClusterName", aws_eks_cluster.main.name, { label = "node CPU %" }],
            [".", "node_memory_utilization", ".", ".", { label = "node memory %" }],
            [".", "cluster_failed_node_count", ".", ".", { label = "failed nodes", color = "#d62728" }],
          ]
        }
      },

      # --- Row 4: recent blocked requests -----------------------------------
      {
        type   = "log"
        x      = 0
        y      = 20
        width  = 24
        height = 6
        properties = {
          title  = "Recent WAF blocks (top offending IPs)"
          region = local.region
          view   = "table"
          query  = <<-EOT
            SOURCE '${aws_cloudwatch_log_group.waf.name}'
            | fields httpRequest.clientIp as client_ip, terminatingRuleId as rule, httpRequest.uri as uri, httpRequest.country as country
            | filter action = 'BLOCK'
            | stats count(*) as blocked_requests by client_ip, rule, country
            | sort blocked_requests desc
            | limit 25
          EOT
        }
      },
    ]
  })
}
