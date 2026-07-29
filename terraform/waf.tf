###############################################################################
# waf.tf — WAFv2 web ACL protecting the streaming ALB
#
# Rule evaluation order (priority ascending — first terminating action wins):
#
#   0  IPSetBlockList          manual/automated blocklist (fast path)
#   1  GeoBlockList            sanctioned / unlicensed territories
#   2  RateLimitPerIP          2000 req / 5 min per source IP  (surge defense)
#   3  RateLimitManifest       tighter limit on manifest endpoints
#   4  AWSCommonRuleSet        OWASP-ish baseline (managed)
#   5  AWSKnownBadInputs       exploit signatures (managed)
#   6  AWSIpReputationList     AWS threat intel (managed)
#   7  AWSSQLiRuleSet          SQL injection (managed)
#   8  AWSLinuxRuleSet         LFI / command injection (managed)
#   9  AWSAnonymousIpList      COUNT only — VPN users are legitimate viewers
#
# Rule 9 is deliberately COUNT rather than BLOCK: blocking VPN/proxy traffic
# outright would break a meaningful share of paying subscribers. It is used as
# a signal that feeds the anomaly detection instead.
###############################################################################

resource "aws_wafv2_ip_set" "blocklist" {
  name               = "${local.name_prefix}-blocklist"
  description        = "IPs blocked at L7. Populated by responders and the GuardDuty automation."
  scope              = "REGIONAL"
  ip_address_version = "IPV4"

  # Seeded empty; entries are added operationally so Terraform does not fight
  # runtime changes.
  addresses = []

  tags = { Name = "${local.name_prefix}-blocklist" }

  lifecycle {
    ignore_changes = [addresses]
  }
}

resource "aws_wafv2_web_acl" "streaming" {
  name        = "${local.name_prefix}-web-acl"
  description = "Traffic defense for the streaming edge: rate limiting, geo blocking, managed exploit rules"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  # --- 0: explicit blocklist -------------------------------------------------
  rule {
    name     = "IPSetBlockList"
    priority = 0

    action {
      block {
        custom_response {
          response_code = 403
        }
      }
    }

    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.blocklist.arn
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "IPSetBlockList"
      sampled_requests_enabled   = true
    }
  }

  # --- 1: geo blocking ------------------------------------------------------
  rule {
    name     = "GeoBlockList"
    priority = 1

    action {
      block {
        custom_response {
          response_code = 451 # Unavailable For Legal Reasons
        }
      }
    }

    statement {
      geo_match_statement {
        country_codes = var.blocked_country_codes
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "GeoBlockList"
      sampled_requests_enabled   = true
    }
  }

  # --- 2: global per-IP rate limit -----------------------------------------
  rule {
    name     = "RateLimitPerIP"
    priority = 2

    action {
      block {
        custom_response {
          response_code = 429

          response_header {
            name  = "Retry-After"
            value = "300"
          }
        }
      }
    }

    statement {
      rate_based_statement {
        limit              = var.waf_rate_limit_per_5min
        aggregate_key_type = "IP"

        # Health checks from our own VPC must never be throttled.
        scope_down_statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.internal_allowlist.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitPerIP"
      sampled_requests_enabled   = true
    }
  }

  # --- 3: tighter limit on manifest endpoints ------------------------------
  # A scraper enumerating the catalogue hits /manifests/ far more often than a
  # real player, which fetches a manifest once per title.
  rule {
    name     = "RateLimitManifestEndpoint"
    priority = 3

    action {
      block {
        custom_response {
          response_code = 429
        }
      }
    }

    statement {
      rate_based_statement {
        limit              = 300
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/manifests/"
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }

            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitManifestEndpoint"
      sampled_requests_enabled   = true
    }
  }

  # --- 4: AWS Managed Common Rule Set --------------------------------------
  rule {
    name     = "AWSCommonRuleSet"
    priority = 4

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"

        # Video segment uploads from the ingest pipeline exceed the 8KB body
        # inspection limit; excluded to avoid false positives on ingest.
        rule_action_override {
          name = "SizeRestrictions_BODY"

          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "NoUserAgent_HEADER"

          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSCommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # --- 5: known bad inputs -------------------------------------------------
  rule {
    name     = "AWSKnownBadInputs"
    priority = 5

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSKnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  # --- 6: Amazon IP reputation list ---------------------------------------
  rule {
    name     = "AWSIpReputationList"
    priority = 6

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAmazonIpReputationList"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSIpReputationList"
      sampled_requests_enabled   = true
    }
  }

  # --- 7: SQL injection ---------------------------------------------------
  rule {
    name     = "AWSSQLiRuleSet"
    priority = 7

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesSQLiRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSSQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # --- 8: Linux / LFI ----------------------------------------------------
  rule {
    name     = "AWSLinuxRuleSet"
    priority = 8

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesLinuxRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSLinuxRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # --- 9: anonymising infrastructure, COUNT only -------------------------
  rule {
    name     = "AWSAnonymousIpListCount"
    priority = 9

    override_action {
      count {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAnonymousIpList"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSAnonymousIpListCount"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-web-acl"
    sampled_requests_enabled   = true
  }

  tags = { Name = "${local.name_prefix}-web-acl" }
}

resource "aws_wafv2_ip_set" "internal_allowlist" {
  name               = "${local.name_prefix}-internal-allowlist"
  description        = "Corporate/monitoring ranges exempt from rate limiting"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = var.trusted_admin_cidrs

  tags = { Name = "${local.name_prefix}-internal-allowlist" }
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.streaming.arn
  web_acl_arn  = aws_wafv2_web_acl.streaming.arn
}

# ---------------------------------------------------------------------------
# WAF logging — full request logs to CloudWatch with PII redaction
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "waf" {
  # WAFv2 requires the log group name to start with "aws-waf-logs-".
  name              = "aws-waf-logs-${local.name_prefix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-waf-logs" }
}

resource "aws_wafv2_web_acl_logging_configuration" "streaming" {
  resource_arn            = aws_wafv2_web_acl.streaming.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  # Never persist session tokens or auth headers in the log stream.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }

  redacted_fields {
    single_header {
      name = "cookie"
    }
  }

  redacted_fields {
    single_header {
      name = "x-playback-token"
    }
  }

  # Only log requests the WAF acted on — full-traffic logging on a streaming
  # edge is prohibitively expensive.
  logging_filter {
    default_behavior = "DROP"

    filter {
      behavior    = "KEEP"
      requirement = "MEETS_ANY"

      condition {
        action_condition {
          action = "BLOCK"
        }
      }

      condition {
        action_condition {
          action = "COUNT"
        }
      }
    }
  }
}

# ---------------------------------------------------------------------------
# WAF alarms
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "waf_blocked_surge" {
  alarm_name          = "${local.name_prefix}-waf-blocked-request-surge"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "BlockedRequests"
  namespace           = "AWS/WAFV2"
  period              = 300
  statistic           = "Sum"
  threshold           = 10000
  alarm_description   = "WAF is blocking >10k requests per 5 min — likely an active L7 flood or scraping campaign."
  treat_missing_data  = "notBreaching"

  dimensions = {
    WebACL = aws_wafv2_web_acl.streaming.name
    Region = local.region
    Rule   = "ALL"
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-waf-blocked-request-surge" }
}

resource "aws_cloudwatch_metric_alarm" "waf_rate_limit_triggered" {
  alarm_name          = "${local.name_prefix}-waf-rate-limit-triggered"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "BlockedRequests"
  namespace           = "AWS/WAFV2"
  period              = 300
  statistic           = "Sum"
  threshold           = 1000
  alarm_description   = "Per-IP rate limit rule is firing heavily — validate it is abuse and not a legitimate launch-night surge before widening the limit."
  treat_missing_data  = "notBreaching"

  dimensions = {
    WebACL = aws_wafv2_web_acl.streaming.name
    Region = local.region
    Rule   = "RateLimitPerIP"
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]

  tags = { Name = "${local.name_prefix}-waf-rate-limit-triggered" }
}
