###############################################################################
# variables.tf — input surface for the streaming platform
###############################################################################

variable "project_name" {
  description = "Short project slug used as a prefix for every resource name."
  type        = string
  default     = "netflix-stream"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.project_name))
    error_message = "project_name must be lowercase alphanumeric/hyphen, 3-25 chars."
  }
}

variable "environment" {
  description = "Deployment environment (dev | staging | prod)."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "owner" {
  description = "Owning team / engineer for tagging and on-call routing."
  type        = string
  default     = "cloud-security-engineering"
}

variable "aws_region" {
  description = "Primary AWS region for the streaming plane."
  type        = string
  default     = "us-east-1"
}

# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR block for the streaming VPC. /16 leaves room for 3 tiers x 3 AZs."
  type        = string
  default     = "10.40.0.0/16"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zone_count" {
  description = "Number of AZs to spread the platform across (3 for prod resilience)."
  type        = number
  default     = 3

  validation {
    condition     = var.availability_zone_count >= 2 && var.availability_zone_count <= 4
    error_message = "availability_zone_count must be between 2 and 4."
  }
}

variable "enable_nat_gateway_per_az" {
  description = <<-EOT
    When true, one NAT gateway per AZ (no cross-AZ blast radius, higher cost).
    When false, a single shared NAT gateway (cheaper, acceptable for dev).
  EOT
  type        = bool
  default     = true
}

variable "trusted_admin_cidrs" {
  description = <<-EOT
    CIDR blocks permitted to reach administrative endpoints. Zero-trust default
    is an RFC1918 corporate range; SSH is not exposed at all (SSM only).
  EOT
  type        = list(string)
  default     = ["10.0.0.0/8"]
}

variable "blocked_country_codes" {
  description = "ISO-3166-1 alpha-2 codes blocked at the WAF (sanctions / no-license territories)."
  type        = list(string)
  default     = ["KP", "IR", "SY", "CU"]
}

# ---------------------------------------------------------------------------
# Streaming compute
# ---------------------------------------------------------------------------

variable "streaming_instance_type" {
  description = "EC2 instance type for the origin streaming fleet."
  type        = string
  default     = "c6i.xlarge"
}

variable "streaming_asg_min_size" {
  description = "Minimum origin instances (one per AZ minimum for HA)."
  type        = number
  default     = 3
}

variable "streaming_asg_max_size" {
  description = "Maximum origin instances during a launch-night traffic surge."
  type        = number
  default     = 30
}

variable "streaming_asg_desired_capacity" {
  description = "Steady-state origin instance count."
  type        = number
  default     = 3
}

variable "streaming_target_cpu_utilization" {
  description = "Target-tracking CPU utilization percentage for surge scaling."
  type        = number
  default     = 55
}

# ---------------------------------------------------------------------------
# EKS
# ---------------------------------------------------------------------------

variable "eks_cluster_version" {
  description = "EKS control plane version."
  type        = string
  default     = "1.29"
}

variable "eks_node_instance_types" {
  description = "Instance types for the managed node group (transcoding/API workloads)."
  type        = list(string)
  default     = ["t3.large"]
}

variable "eks_node_min_size" {
  description = "Minimum EKS worker nodes."
  type        = number
  default     = 2
}

variable "eks_node_max_size" {
  description = "Maximum EKS worker nodes under surge."
  type        = number
  default     = 10
}

variable "eks_node_desired_size" {
  description = "Desired EKS worker nodes."
  type        = number
  default     = 3
}

variable "eks_public_access_cidrs" {
  description = "CIDRs allowed to reach the EKS public API endpoint (empty = private only)."
  type        = list(string)
  default     = []
}

# ---------------------------------------------------------------------------
# Aurora (subscriber / entitlement data)
# ---------------------------------------------------------------------------

variable "aurora_engine_version" {
  description = "Aurora PostgreSQL engine version."
  type        = string
  default     = "15.4"
}

variable "aurora_instance_class" {
  description = "Instance class for Aurora writer/reader instances."
  type        = string
  default     = "db.r6g.large"
}

variable "aurora_reader_count" {
  description = "Number of Aurora read replicas (entitlement read fan-out)."
  type        = number
  default     = 2
}

variable "aurora_database_name" {
  description = "Initial logical database name."
  type        = string
  default     = "subscribers"
}

variable "aurora_master_username" {
  description = "Aurora master username. Password is generated and stored in Secrets Manager."
  type        = string
  default     = "stream_admin"
  sensitive   = true
}

variable "aurora_backup_retention_days" {
  description = "Automated backup retention in days."
  type        = number
  default     = 14
}

variable "aurora_deletion_protection" {
  description = "Block accidental `terraform destroy` of subscriber data."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------------------
# Security / observability
# ---------------------------------------------------------------------------

variable "security_alert_emails" {
  description = "Email addresses subscribed to the HIGH/CRITICAL findings SNS topic."
  type        = list(string)
  default     = []
}

variable "waf_rate_limit_per_5min" {
  description = "Requests per 5-minute window per source IP before the WAF blocks."
  type        = number
  default     = 2000

  validation {
    condition     = var.waf_rate_limit_per_5min >= 100
    error_message = "AWS requires a rate-based limit of at least 100."
  }
}

variable "flow_log_retention_days" {
  description = "Retention (days) for VPC flow logs in S3 before Glacier transition."
  type        = number
  default     = 90
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days."
  type        = number
  default     = 90
}

variable "cpu_alarm_threshold" {
  description = "Origin fleet CPU percentage that raises a capacity alarm."
  type        = number
  default     = 80
}

variable "error_rate_alarm_threshold" {
  description = "ALB 4xx-per-minute count that raises an abuse/error alarm."
  type        = number
  default     = 50
}

variable "slack_webhook_url" {
  description = "Optional Slack incoming webhook for the GuardDuty responder Lambda."
  type        = string
  default     = ""
  sensitive   = true
}

variable "enable_automated_containment" {
  description = <<-EOT
    Arms the threat_response Lambda to perform real containment (isolate the
    instance, snapshot its volumes, revoke its IAM sessions) instead of a
    dry run.

    Left false by default on purpose: containment is destructive and
    customer-visible, so it should be exercised in dry-run mode against real
    findings before anyone trusts it in production. See docs/runbook.md
    section 1.1.
  EOT
  type        = bool
  default     = false
}
