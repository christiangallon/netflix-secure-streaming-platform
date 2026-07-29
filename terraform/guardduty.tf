###############################################################################
# guardduty.tf — threat detection and automated response wiring
#
# Flow:
#
#   GuardDuty finding (severity >= 7.0)
#        │
#        ├──> EventBridge rule ──> SNS topic ──> email / Slack / PagerDuty
#        │
#        └──> EventBridge rule ──> Lambda (guardduty_processor.py)
#                                     ├─ extract malicious remote IP
#                                     ├─ insert DENY entry in private NACL
#                                     └─ publish enriched alert to SNS
#
# Severity mapping used throughout: LOW 1.0-3.9, MEDIUM 4.0-6.9,
# HIGH 7.0-8.9, CRITICAL 9.0-10.0.
###############################################################################

resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }

    kubernetes {
      audit_logs {
        enable = true
      }
    }

    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = { Name = "${local.name_prefix}-guardduty" }
}

# Runtime Monitoring covers EC2 and EKS at the process level (detects reverse
# shells and crypto-miners that network-only detection misses).
resource "aws_guardduty_detector_feature" "runtime_monitoring" {
  detector_id = aws_guardduty_detector.main.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = "ENABLED"
  }

  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
}

resource "aws_guardduty_detector_feature" "rds_login_events" {
  detector_id = aws_guardduty_detector.main.id
  name        = "RDS_LOGIN_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "lambda_network_logs" {
  detector_id = aws_guardduty_detector.main.id
  name        = "LAMBDA_NETWORK_LOGS"
  status      = "ENABLED"
}

# ---------------------------------------------------------------------------
# Suppression filter — archive the well-understood, non-actionable finding
# type that our own SSM-based patching triggers, so responders are not
# desensitised by noise.
# ---------------------------------------------------------------------------

resource "aws_guardduty_filter" "suppress_expected_ssm" {
  name        = "${local.name_prefix}-suppress-low-severity-ssm"
  detector_id = aws_guardduty_detector.main.id
  action      = "ARCHIVE"
  rank        = 1
  description = "Archive LOW severity Recon findings originating from our own SSM automation."

  finding_criteria {
    criterion {
      field = "severity"
      # GuardDuty stores severity as an integer bucket for filtering: 1 = LOW,
      # 4 = MEDIUM, 7 = HIGH, 8 = CRITICAL. `less_than` 4 therefore matches the
      # entire LOW band.
      less_than = "4"
    }

    criterion {
      field  = "type"
      equals = ["Recon:EC2/PortProbeUnprotectedPort"]
    }
  }
}

###############################################################################
# SNS alerting
###############################################################################

resource "aws_sns_topic" "security_alerts" {
  name              = "${local.name_prefix}-security-alerts"
  kms_master_key_id = aws_kms_key.platform.id

  tags = { Name = "${local.name_prefix}-security-alerts" }
}

data "aws_iam_policy_document" "security_alerts_topic" {
  statement {
    sid    = "AllowEventBridgePublish"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "AllowCloudWatchAlarmsPublish"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.security_alerts_topic.json
}

resource "aws_sns_topic_subscription" "security_email" {
  for_each = toset(var.security_alert_emails)

  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

###############################################################################
# EventBridge routing
###############################################################################

# --- HIGH / CRITICAL findings -> SNS ----------------------------------------
resource "aws_cloudwatch_event_rule" "guardduty_high_severity" {
  name        = "${local.name_prefix}-guardduty-high-severity"
  description = "Route GuardDuty findings with severity >= 7.0 (HIGH/CRITICAL) to the security topic"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7.0] }]
    }
  })

  tags = { Name = "${local.name_prefix}-guardduty-high-severity" }
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_high_severity.name
  target_id = "SecurityAlertsTopic"
  arn       = aws_sns_topic.security_alerts.arn

  # Human-readable message instead of the raw 200-line finding JSON.
  input_transformer {
    input_paths = {
      severity    = "$.detail.severity"
      type        = "$.detail.type"
      title       = "$.detail.title"
      description = "$.detail.description"
      account     = "$.detail.accountId"
      region      = "$.detail.region"
      findingId   = "$.detail.id"
      resource    = "$.detail.resource.resourceType"
    }

    input_template = <<-EOT
      "GUARDDUTY ALERT [severity <severity>] <type>"
      "Title:       <title>"
      "Description: <description>"
      "Resource:    <resource>"
      "Account:     <account>  Region: <region>"
      "Finding ID:  <findingId>"
      "Console:     https://console.aws.amazon.com/guardduty/home?region=<region>#/findings?search=id%3D<findingId>"
      "Runbook:     docs/runbook.md -> 'GuardDuty HIGH/CRITICAL finding'"
    EOT
  }
}

# --- Network-based findings -> auto-block Lambda ----------------------------
resource "aws_cloudwatch_event_rule" "guardduty_auto_block" {
  name        = "${local.name_prefix}-guardduty-auto-block"
  description = "Send network-origin GuardDuty findings to the auto-block responder"

  # Only finding types that carry a meaningful attacker IP are routed here;
  # blocking on a finding without a remote IP would be a no-op or, worse, could
  # block a legitimate AWS service address.
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 5.0] }]
      type = [
        { prefix = "UnauthorizedAccess:EC2/" },
        { prefix = "Recon:EC2/" },
        { prefix = "Trojan:EC2/" },
        { prefix = "Backdoor:EC2/" },
        { prefix = "CryptoCurrency:EC2/" },
        { prefix = "Impact:EC2/" },
      ]
    }
  })

  tags = { Name = "${local.name_prefix}-guardduty-auto-block" }
}

resource "aws_cloudwatch_event_target" "guardduty_auto_block" {
  rule      = aws_cloudwatch_event_rule.guardduty_auto_block.name
  target_id = "GuardDutyProcessorLambda"
  arn       = aws_lambda_function.guardduty_processor.arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 3
  }

  dead_letter_config {
    arn = aws_sqs_queue.responder_dlq.arn
  }
}

resource "aws_lambda_permission" "guardduty_events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.guardduty_processor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_auto_block.arn
}

resource "aws_sqs_queue" "responder_dlq" {
  name                      = "${local.name_prefix}-responder-dlq"
  message_retention_seconds = 1209600 # 14 days
  kms_master_key_id         = aws_kms_key.platform.id
  sqs_managed_sse_enabled   = false

  tags = { Name = "${local.name_prefix}-responder-dlq" }
}

data "aws_iam_policy_document" "responder_dlq" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.responder_dlq.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.guardduty_auto_block.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "responder_dlq" {
  queue_url = aws_sqs_queue.responder_dlq.id
  policy    = data.aws_iam_policy_document.responder_dlq.json
}

resource "aws_cloudwatch_metric_alarm" "responder_dlq_messages" {
  alarm_name          = "${local.name_prefix}-responder-dlq-not-empty"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "Automated threat response failed — findings are sitting in the DLQ unprocessed. Manual triage required."
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = aws_sqs_queue.responder_dlq.name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-responder-dlq-not-empty" }
}

###############################################################################
# Lambda packaging
###############################################################################

data "archive_file" "guardduty_processor" {
  type        = "zip"
  source_file = "${path.module}/../python/guardduty_processor.py"
  output_path = "${path.module}/build/guardduty_processor.zip"
}

data "archive_file" "traffic_monitor" {
  type        = "zip"
  source_file = "${path.module}/../python/traffic_monitor.py"
  output_path = "${path.module}/build/traffic_monitor.zip"
}

data "archive_file" "threat_response" {
  type        = "zip"
  source_file = "${path.module}/../python/threat_response.py"
  output_path = "${path.module}/build/threat_response.zip"
}

data "archive_file" "content_access_auditor" {
  type        = "zip"
  source_file = "${path.module}/../python/content_access_auditor.py"
  output_path = "${path.module}/build/content_access_auditor.zip"
}

resource "aws_lambda_function" "guardduty_processor" {
  function_name = "${local.name_prefix}-guardduty-processor"
  description   = "Parses GuardDuty findings and auto-blocks malicious source IPs at the NACL"

  filename         = data.archive_file.guardduty_processor.output_path
  source_code_hash = data.archive_file.guardduty_processor.output_base64sha256

  role        = aws_iam_role.lambda_security_automation.arn
  handler     = "guardduty_processor.lambda_handler"
  runtime     = "python3.12"
  timeout     = 60
  memory_size = 256

  # Attached to the VPC so NACL/EC2 calls traverse the private VPC endpoints
  # rather than the public AWS API surface.
  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.lambda.id]
  }

  environment {
    variables = {
      NACL_ID           = aws_network_acl.private.id
      SNS_TOPIC_ARN     = aws_sns_topic.security_alerts.arn
      MIN_RULE_NUMBER   = "1"
      MAX_RULE_NUMBER   = "99"
      VPC_CIDR          = var.vpc_cidr
      SLACK_WEBHOOK_URL = var.slack_webhook_url
      DRY_RUN           = var.environment == "prod" ? "false" : "true"
      LOG_LEVEL         = "INFO"
    }
  }

  tracing_config {
    mode = "Active"
  }

  tags = { Name = "${local.name_prefix}-guardduty-processor" }

  depends_on = [
    aws_iam_role_policy_attachment.lambda_security_automation,
    aws_iam_role_policy_attachment.lambda_vpc_access,
    aws_cloudwatch_log_group.guardduty_processor,
  ]
}

resource "aws_cloudwatch_log_group" "guardduty_processor" {
  name              = "/aws/lambda/${local.name_prefix}-guardduty-processor"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-guardduty-processor-logs" }
}

# ---------------------------------------------------------------------------
# Traffic monitor — scheduled surge / anomaly detection
# ---------------------------------------------------------------------------

resource "aws_lambda_function" "traffic_monitor" {
  function_name = "${local.name_prefix}-traffic-monitor"
  description   = "Evaluates streaming traffic metrics and raises surge/abuse alarms"

  filename         = data.archive_file.traffic_monitor.output_path
  source_code_hash = data.archive_file.traffic_monitor.output_base64sha256

  role        = aws_iam_role.lambda_security_automation.arn
  handler     = "traffic_monitor.lambda_handler"
  runtime     = "python3.12"
  timeout     = 120
  memory_size = 256

  environment {
    variables = {
      SNS_TOPIC_ARN            = aws_sns_topic.security_alerts.arn
      ALB_ARN_SUFFIX           = aws_lb.streaming.arn_suffix
      TARGET_GROUP_SUFFIX      = aws_lb_target_group.streaming.arn_suffix
      ASG_NAME                 = aws_autoscaling_group.streaming.name
      WEB_ACL_NAME             = aws_wafv2_web_acl.streaming.name
      SCALE_OUT_POLICY_ARN     = aws_autoscaling_policy.emergency_scale_out.arn
      METRIC_NAMESPACE         = "${var.project_name}/streaming"
      LOOKBACK_MINUTES         = "30"
      ERROR_RATE_THRESHOLD     = "5.0"
      P95_LATENCY_THRESHOLD_MS = "1500"
      SURGE_MULTIPLIER         = "3.0"
      # Outside production the monitor observes and reports but never touches
      # capacity, so the classifier can be exercised safely against real
      # traffic before it is trusted to act.
      DRY_RUN   = var.environment == "prod" ? "false" : "true"
      LOG_LEVEL = "INFO"
    }
  }

  tracing_config {
    mode = "Active"
  }

  tags = { Name = "${local.name_prefix}-traffic-monitor" }

  depends_on = [aws_cloudwatch_log_group.traffic_monitor]
}

resource "aws_cloudwatch_log_group" "traffic_monitor" {
  name              = "/aws/lambda/${local.name_prefix}-traffic-monitor"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-traffic-monitor-logs" }
}

resource "aws_cloudwatch_event_rule" "traffic_monitor_schedule" {
  name                = "${local.name_prefix}-traffic-monitor-schedule"
  description         = "Run the streaming traffic anomaly check every 5 minutes"
  schedule_expression = "rate(5 minutes)"

  tags = { Name = "${local.name_prefix}-traffic-monitor-schedule" }
}

resource "aws_cloudwatch_event_target" "traffic_monitor" {
  rule      = aws_cloudwatch_event_rule.traffic_monitor_schedule.name
  target_id = "TrafficMonitorLambda"
  arn       = aws_lambda_function.traffic_monitor.arn
}

resource "aws_lambda_permission" "traffic_monitor_schedule" {
  statement_id  = "AllowScheduledInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.traffic_monitor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.traffic_monitor_schedule.arn
}

# ---------------------------------------------------------------------------
# Content access auditor — hourly S3 access log analysis
# ---------------------------------------------------------------------------

resource "aws_lambda_function" "content_access_auditor" {
  function_name = "${local.name_prefix}-content-access-auditor"
  description   = "Detects anomalous premium-content download patterns in S3 access logs"

  filename         = data.archive_file.content_access_auditor.output_path
  source_code_hash = data.archive_file.content_access_auditor.output_base64sha256

  role        = aws_iam_role.lambda_security_automation.arn
  handler     = "content_access_auditor.lambda_handler"
  runtime     = "python3.12"
  timeout     = 300
  memory_size = 512

  environment {
    variables = {
      LOG_BUCKET               = aws_s3_bucket.logs.id
      LOG_PREFIX               = "s3-access-logs/content/"
      SNS_TOPIC_ARN            = aws_sns_topic.security_alerts.arn
      LOOKBACK_HOURS           = "1"
      VOLUME_THRESHOLD_GB      = "50"
      REQUEST_THRESHOLD        = "5000"
      DISTINCT_ASSET_THRESHOLD = "200"
      AFTER_HOURS_START        = "1"
      AFTER_HOURS_END          = "5"
      LOG_LEVEL                = "INFO"
    }
  }

  tags = { Name = "${local.name_prefix}-content-access-auditor" }

  depends_on = [aws_cloudwatch_log_group.content_access_auditor]
}

# ---------------------------------------------------------------------------
# Containment responder -- threat_response.py
# ---------------------------------------------------------------------------
# Deliberately NOT wired to an EventBridge rule.
#
# Quarantining a host is a destructive, customer-visible action: it drops the
# instance out of service. A trigger that fires on any HIGH finding is also an
# attack surface -- an adversary who can influence finding generation (noisy
# scanning against a handful of hosts, for example) could walk the responder
# across the fleet and cause the outage themselves. GuardDuty findings are
# high quality but they are not a authorisation decision.
#
# So containment stays a *one-click* action rather than a *zero-click* one:
# the function is deployed, permissioned, tested and documented in the runbook
# (section 1.1), and the responder invokes it from the console, the CLI, or a
# ChatOps command with the instance id. That keeps mean-time-to-contain in the
# tens of seconds while keeping a human in the authorisation loop.
#
#   aws lambda invoke --function-name ${local.name_prefix}-threat-response \
#     --payload '{"instance_id":"i-0abc","reason":"GuardDuty finding <id>"}' \
#     /dev/stdout
resource "aws_lambda_function" "threat_response" {
  function_name = "${local.name_prefix}-threat-response"
  description   = "Isolates a compromised origin instance, snapshots its volumes and revokes its IAM sessions"

  filename         = data.archive_file.threat_response.output_path
  source_code_hash = data.archive_file.threat_response.output_base64sha256

  role        = aws_iam_role.lambda_security_automation.arn
  handler     = "threat_response.lambda_handler"
  runtime     = "python3.12"
  timeout     = 300
  memory_size = 256

  # Not VPC-attached on purpose. Containment must keep working when the VPC
  # itself is the problem -- exhausted ENIs, a NAT gateway failure, or a NACL
  # change that the responder Lambda would otherwise be subject to. The
  # trade-off (traffic to the EC2/IAM endpoints leaves via the AWS public
  # endpoints rather than a VPC endpoint) is acceptable for a break-glass path
  # that handles no customer data.

  environment {
    variables = {
      QUARANTINE_SG_ID = aws_security_group.quarantine.id
      SNS_TOPIC_ARN    = aws_sns_topic.security_alerts.arn
      PROJECT_NAME     = var.project_name
      SNAPSHOT_VOLUMES = "true"
      REVOKE_SESSIONS  = "true"
      # Containment is destructive, so it is simulated everywhere except
      # production. Flip `enable_automated_containment` to arm it.
      DRY_RUN   = var.enable_automated_containment ? "false" : "true"
      LOG_LEVEL = "INFO"
    }
  }

  tracing_config {
    mode = "Active"
  }

  tags = { Name = "${local.name_prefix}-threat-response" }

  depends_on = [aws_cloudwatch_log_group.threat_response]
}

resource "aws_cloudwatch_log_group" "threat_response" {
  name              = "/aws/lambda/${local.name_prefix}-threat-response"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-threat-response-logs" }
}

resource "aws_cloudwatch_log_group" "content_access_auditor" {
  name              = "/aws/lambda/${local.name_prefix}-content-access-auditor"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-content-access-auditor-logs" }
}

resource "aws_cloudwatch_event_rule" "content_auditor_schedule" {
  name                = "${local.name_prefix}-content-auditor-schedule"
  description         = "Hourly premium-content access audit"
  schedule_expression = "rate(1 hour)"

  tags = { Name = "${local.name_prefix}-content-auditor-schedule" }
}

resource "aws_cloudwatch_event_target" "content_auditor" {
  rule      = aws_cloudwatch_event_rule.content_auditor_schedule.name
  target_id = "ContentAccessAuditorLambda"
  arn       = aws_lambda_function.content_access_auditor.arn
}

resource "aws_lambda_permission" "content_auditor_schedule" {
  statement_id  = "AllowScheduledInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.content_access_auditor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.content_auditor_schedule.arn
}
