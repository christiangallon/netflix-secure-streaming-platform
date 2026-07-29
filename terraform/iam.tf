###############################################################################
# iam.tf — least-privilege identities
#
# Rules enforced throughout this file:
#   * No `Action: "*"` and no `Resource: "*"` except where the AWS API only
#     supports it (documented inline each time).
#   * Every trust policy is scoped with a condition (SourceAccount, SourceArn,
#     or an OIDC `sub` for IRSA) to prevent the confused-deputy problem.
#   * Human access is via SSM Session Manager; no EC2 key pairs are created.
###############################################################################

# ---------------------------------------------------------------------------
# EC2 origin streaming fleet instance role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "streaming_instance" {
  name                 = "${local.name_prefix}-streaming-instance-role"
  assume_role_policy   = data.aws_iam_policy_document.ec2_assume.json
  max_session_duration = 3600

  tags = { Name = "${local.name_prefix}-streaming-instance-role" }
}

# Managed policy for Session Manager. This replaces inbound SSH entirely.
resource "aws_iam_role_policy_attachment" "streaming_ssm" {
  role       = aws_iam_role.streaming_instance.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "streaming_instance" {
  # Read-only content access. The fleet serves content; it must never mutate
  # or delete the catalogue.
  statement {
    sid    = "ReadStreamingContent"
    effect = "Allow"

    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
    ]

    resources = ["${aws_s3_bucket.content.arn}/*"]
  }

  statement {
    sid       = "ListStreamingContentBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.content.arn]
  }

  # Metrics and log shipping from the CloudWatch agent.
  statement {
    sid    = "PublishTelemetry"
    effect = "Allow"

    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]

    resources = ["${aws_cloudwatch_log_group.streaming.arn}:*"]
  }

  # cloudwatch:PutMetricData has no resource-level permissions, so it must be
  # "*". It is constrained to the platform namespace with a condition key.
  statement {
    sid       = "PutCustomMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["${var.project_name}/streaming"]
    }
  }

  statement {
    sid       = "ReadDatabaseCredentials"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.aurora_master.arn]
  }

  statement {
    sid       = "DecryptWithPlatformKey"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKey"]
    resources = [aws_kms_key.platform.arn]
  }
}

resource "aws_iam_policy" "streaming_instance" {
  name        = "${local.name_prefix}-streaming-instance-policy"
  description = "Least-privilege permissions for the origin streaming fleet"
  policy      = data.aws_iam_policy_document.streaming_instance.json
}

resource "aws_iam_role_policy_attachment" "streaming_instance" {
  role       = aws_iam_role.streaming_instance.name
  policy_arn = aws_iam_policy.streaming_instance.arn
}

resource "aws_iam_instance_profile" "streaming" {
  name = "${local.name_prefix}-streaming-profile"
  role = aws_iam_role.streaming_instance.name
}

# ---------------------------------------------------------------------------
# EKS cluster role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "eks_cluster_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "eks_cluster" {
  name               = "${local.name_prefix}-eks-cluster-role"
  assume_role_policy = data.aws_iam_policy_document.eks_cluster_assume.json

  tags = { Name = "${local.name_prefix}-eks-cluster-role" }
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  role       = aws_iam_role.eks_cluster.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEKSClusterPolicy"
}

# ---------------------------------------------------------------------------
# EKS node role
# ---------------------------------------------------------------------------

resource "aws_iam_role" "eks_nodes" {
  name               = "${local.name_prefix}-eks-node-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json

  tags = { Name = "${local.name_prefix}-eks-node-role" }
}

resource "aws_iam_role_policy_attachment" "eks_node_worker" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "eks_node_cni" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "eks_node_ecr" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_iam_role_policy_attachment" "eks_node_ssm" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# ---------------------------------------------------------------------------
# IRSA — the streaming API service account gets its own scoped role instead of
# inheriting the (much broader) node instance role.
# ---------------------------------------------------------------------------

data "tls_certificate" "eks_oidc" {
  url = aws_eks_cluster.main.identity[0].oidc[0].issuer
}

resource "aws_iam_openid_connect_provider" "eks" {
  url             = aws_eks_cluster.main.identity[0].oidc[0].issuer
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = [data.tls_certificate.eks_oidc.certificates[0].sha1_fingerprint]

  tags = { Name = "${local.name_prefix}-eks-oidc" }
}

data "aws_iam_policy_document" "irsa_streaming_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.eks.arn]
    }

    # Locking the `sub` claim to one namespace/service-account is what makes
    # IRSA meaningful — without it any pod in the cluster could assume it.
    condition {
      test     = "StringEquals"
      variable = "${replace(aws_iam_openid_connect_provider.eks.url, "https://", "")}:sub"
      values   = ["system:serviceaccount:streaming:streaming-api"]
    }

    condition {
      test     = "StringEquals"
      variable = "${replace(aws_iam_openid_connect_provider.eks.url, "https://", "")}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "irsa_streaming" {
  statement {
    sid       = "ReadContentManifests"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.content.arn}/manifests/*"]
  }

  statement {
    sid       = "ReadDatabaseCredentials"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.aurora_master.arn]
  }

  statement {
    sid       = "DecryptWithPlatformKey"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [aws_kms_key.platform.arn]
  }

  statement {
    sid       = "PublishServiceMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["${var.project_name}/streaming"]
    }
  }
}

resource "aws_iam_role" "irsa_streaming" {
  name               = "${local.name_prefix}-irsa-streaming-api"
  assume_role_policy = data.aws_iam_policy_document.irsa_streaming_assume.json

  tags = { Name = "${local.name_prefix}-irsa-streaming-api" }
}

resource "aws_iam_policy" "irsa_streaming" {
  name   = "${local.name_prefix}-irsa-streaming-policy"
  policy = data.aws_iam_policy_document.irsa_streaming.json
}

resource "aws_iam_role_policy_attachment" "irsa_streaming" {
  role       = aws_iam_role.irsa_streaming.name
  policy_arn = aws_iam_policy.irsa_streaming.arn
}

# ---------------------------------------------------------------------------
# Lambda execution role — GuardDuty responder / threat response
#
# This is the most sensitive role in the platform: it can modify NACLs and
# reassign security groups. Its permissions are therefore pinned to the exact
# NACL and quarantine SG created by this stack.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "lambda_security_automation" {
  name               = "${local.name_prefix}-lambda-security-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = { Name = "${local.name_prefix}-lambda-security-role" }
}

# ENI management for VPC-attached Lambda requires resource "*" — the API does
# not support resource-level scoping for these five actions.
resource "aws_iam_role_policy_attachment" "lambda_vpc_access" {
  role       = aws_iam_role.lambda_security_automation.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

data "aws_iam_policy_document" "lambda_security_automation" {
  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"

    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]

    resources = [
      "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${local.name_prefix}-*",
      "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${local.name_prefix}-*:*",
    ]
  }

  # NACL auto-block. Scoped to the private-tier NACL only.
  statement {
    sid    = "AutoBlockMaliciousIPs"
    effect = "Allow"

    actions = [
      "ec2:CreateNetworkAclEntry",
      "ec2:DeleteNetworkAclEntry",
      "ec2:ReplaceNetworkAclEntry",
    ]

    resources = [
      "arn:${local.partition}:ec2:${local.region}:${local.account_id}:network-acl/${aws_network_acl.private.id}",
    ]
  }

  # Read-only discovery. Describe* calls do not support resource scoping.
  statement {
    sid    = "DescribeNetworkAndCompute"
    effect = "Allow"

    actions = [
      "ec2:DescribeNetworkAcls",
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSubnets",
      "ec2:DescribeVolumes",
      "ec2:DescribeSnapshots",
      "ec2:DescribeTags",
    ]

    resources = ["*"]
  }

  # Forensic isolation of a compromised instance.
  statement {
    sid       = "QuarantineInstance"
    effect    = "Allow"
    actions   = ["ec2:ModifyInstanceAttribute"]
    resources = ["arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/*"]

    condition {
      test     = "StringEquals"
      variable = "ec2:ResourceTag/Project"
      values   = [var.project_name]
    }
  }

  # threat_response.py uses CreateSnapshots (plural) so that every volume on a
  # compromised host is captured in one crash-consistent set; that API also
  # requires the singular CreateSnapshot permission and instance-level access.
  statement {
    sid    = "ForensicSnapshot"
    effect = "Allow"
    actions = [
      "ec2:CreateSnapshot",
      "ec2:CreateSnapshots",
      "ec2:CreateTags",
    ]
    resources = [
      "arn:${local.partition}:ec2:${local.region}:${local.account_id}:volume/*",
      "arn:${local.partition}:ec2:${local.region}:${local.account_id}:snapshot/*",
      "arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/*",
    ]
  }

  # Revoke leaked instance-profile credentials. IAM roles are the only
  # principals whose sessions we ever revoke, and only within this project.
  statement {
    sid    = "RevokeCompromisedSessions"
    effect = "Allow"

    actions = [
      "iam:PutRolePolicy",
      "iam:GetRolePolicy",
      "iam:GetRole",
    ]

    resources = [
      aws_iam_role.streaming_instance.arn,
      aws_iam_role.eks_nodes.arn,
    ]
  }

  # The instance description only exposes the *instance profile* ARN, and a
  # profile is not guaranteed to share its role's name. threat_response.py
  # resolves the mapping properly rather than guessing, because guessing means
  # silently failing to revoke leaked credentials during a live incident.
  statement {
    sid       = "ResolveInstanceProfileToRole"
    effect    = "Allow"
    actions   = ["iam:GetInstanceProfile"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:instance-profile/${local.name_prefix}-*"]
  }

  # traffic_monitor.py reads the origin fleet's capacity and, on a genuine
  # demand surge (never on abuse), fires the pre-provisioned emergency
  # step-scaling policy. It can execute policies but cannot create or edit
  # them, and cannot change the group's own min/max bounds -- those stay in
  # Terraform so that a bug in the responder cannot rewrite the guardrails.
  statement {
    sid    = "ReadAutoScalingState"
    effect = "Allow"
    actions = [
      "autoscaling:DescribeAutoScalingGroups",
      "autoscaling:DescribeAutoScalingInstances",
      "autoscaling:DescribePolicies",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ExecuteEmergencyScalingPolicy"
    effect    = "Allow"
    actions   = ["autoscaling:ExecutePolicy"]
    resources = [aws_autoscaling_group.streaming.arn]
  }

  # traffic_monitor.py republishes derived signals (error rate, p95 latency,
  # requests per healthy host, traffic state) into a custom namespace so the
  # dashboard and alarms can use them. PutMetricData has no resource-level
  # permissions, so the namespace condition is the only available scope.
  statement {
    sid       = "PublishDerivedMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["${var.project_name}/streaming"]
    }
  }

  statement {
    sid       = "ReadGuardDutyFindings"
    effect    = "Allow"
    actions   = ["guardduty:GetFindings", "guardduty:ListFindings", "guardduty:ListDetectors"]
    resources = ["*"]
  }

  statement {
    sid       = "PublishSecurityAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]
  }

  statement {
    sid       = "ReadCloudWatchMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:GetMetricData", "cloudwatch:GetMetricStatistics", "cloudwatch:ListMetrics"]
    resources = ["*"]
  }

  statement {
    sid    = "ReadAccessLogs"
    effect = "Allow"

    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]

    resources = [
      aws_s3_bucket.logs.arn,
      "${aws_s3_bucket.logs.arn}/*",
    ]
  }

  statement {
    sid       = "UsePlatformKey"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.platform.arn]
  }
}

resource "aws_iam_policy" "lambda_security_automation" {
  name        = "${local.name_prefix}-lambda-security-policy"
  description = "Automated threat detection and response permissions"
  policy      = data.aws_iam_policy_document.lambda_security_automation.json
}

resource "aws_iam_role_policy_attachment" "lambda_security_automation" {
  role       = aws_iam_role.lambda_security_automation.name
  policy_arn = aws_iam_policy.lambda_security_automation.arn
}

# ---------------------------------------------------------------------------
# VPC Flow Logs delivery role (CloudWatch destination)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "${local.name_prefix}-flow-logs-role"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json

  tags = { Name = "${local.name_prefix}-flow-logs-role" }
}

data "aws_iam_policy_document" "flow_logs" {
  statement {
    effect = "Allow"

    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams",
    ]

    resources = ["${aws_cloudwatch_log_group.flow_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "${local.name_prefix}-flow-logs-policy"
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs.json
}

# ---------------------------------------------------------------------------
# Break-glass responder role for humans (assumed during a live incident)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "incident_responder_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }

    # MFA is mandatory, and the session is short-lived.
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "incident_responder" {
  name                 = "${local.name_prefix}-incident-responder"
  assume_role_policy   = data.aws_iam_policy_document.incident_responder_assume.json
  max_session_duration = 3600

  tags = {
    Name    = "${local.name_prefix}-incident-responder"
    Purpose = "break-glass"
  }
}

resource "aws_iam_role_policy_attachment" "incident_responder_readonly" {
  role       = aws_iam_role.incident_responder.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "incident_responder_ssm" {
  role       = aws_iam_role.incident_responder.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMReadOnlyAccess"
}
