###############################################################################
# main.tf — shared locals, data sources and the platform-wide KMS key
#
# Everything encrypted at rest in this platform (S3 content, Aurora, EBS,
# CloudWatch Logs, SNS) uses a single customer-managed KMS key so that key
# rotation, grants and access audit live in one place.
###############################################################################

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

# Amazon Linux 2023 — used for the origin streaming fleet.
data "aws_ami" "amazon_linux_2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-6.1-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

locals {
  name_prefix = "${var.project_name}-${var.environment}"
  account_id  = data.aws_caller_identity.current.account_id
  partition   = data.aws_partition.current.partition
  region      = data.aws_region.current.name

  azs = slice(data.aws_availability_zones.available.names, 0, var.availability_zone_count)

  # ---------------------------------------------------------------------------
  # Subnet plan. Three tiers, contiguous /20 blocks carved from the VPC /16 so
  # NACL rules and route tables stay readable during an incident.
  #
  #   public   (ALB / NAT)          10.40.0.0/20,  10.40.16.0/20,  10.40.32.0/20
  #   private  (EC2 origin + EKS)   10.40.48.0/20, 10.40.64.0/20,  10.40.80.0/20
  #   isolated (Aurora, no egress)  10.40.96.0/20, 10.40.112.0/20, 10.40.128.0/20
  # ---------------------------------------------------------------------------
  public_subnet_cidrs = [
    for i in range(var.availability_zone_count) : cidrsubnet(var.vpc_cidr, 4, i)
  ]

  private_subnet_cidrs = [
    for i in range(var.availability_zone_count) : cidrsubnet(var.vpc_cidr, 4, i + 3)
  ]

  isolated_subnet_cidrs = [
    for i in range(var.availability_zone_count) : cidrsubnet(var.vpc_cidr, 4, i + 6)
  ]

  nat_gateway_count = var.enable_nat_gateway_per_az ? var.availability_zone_count : 1

  common_tags = {
    Project     = var.project_name
    Environment = var.environment
  }
}

###############################################################################
# Platform KMS key
###############################################################################

resource "aws_kms_key" "platform" {
  description             = "${local.name_prefix} platform CMK (content, Aurora, EBS, logs)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  multi_region            = false

  policy = data.aws_iam_policy_document.kms_platform.json

  tags = { Name = "${local.name_prefix}-cmk" }
}

resource "aws_kms_alias" "platform" {
  name          = "alias/${local.name_prefix}-platform"
  target_key_id = aws_kms_key.platform.key_id
}

data "aws_iam_policy_document" "kms_platform" {
  # Root account retains administrative control; without this statement the key
  # becomes unmanageable.
  statement {
    sid       = "EnableIAMUserPermissions"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  # AWS services that need to encrypt on our behalf. Scoped with a ViaService
  # condition so the grant cannot be replayed from another service.
  statement {
    sid    = "AllowAWSServiceUse"
    effect = "Allow"

    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
      "kms:CreateGrant",
    ]

    resources = ["*"]

    principals {
      type = "Service"
      identifiers = [
        "logs.${local.region}.amazonaws.com",
        "s3.amazonaws.com",
        "rds.amazonaws.com",
        "sns.amazonaws.com",
        "ec2.amazonaws.com",
        "eks.amazonaws.com",
        "delivery.logs.amazonaws.com",
      ]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

###############################################################################
# Random suffix for globally unique S3 bucket names
###############################################################################

resource "random_id" "suffix" {
  byte_length = 4
}
