###############################################################################
# security_groups.tf — least-privilege, reference-based security groups
#
# Every rule is written as a separate `aws_vpc_security_group_*_rule` resource
# rather than an inline block so that:
#   * incident responders can delete a single rule without a full SG replace,
#   * `terraform plan` output names the exact rule that changed,
#   * peer SGs are referenced by ID (not CIDR) so scaling never widens access.
#
# Nothing in this file allows SSH (22) from anywhere. Operator access is via
# AWS Systems Manager Session Manager only — see iam.tf.
###############################################################################

# ---------------------------------------------------------------------------
# Public ALB
# ---------------------------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${local.name_prefix}-alb-sg"
  description = "Public ALB for subscriber streaming traffic"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-alb-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS playback and manifest requests from subscribers"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTP, redirected to HTTPS at the listener"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_origin" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward to origin streaming fleet"
  referenced_security_group_id = aws_security_group.streaming.id
  from_port                    = 8443
  to_port                      = 8443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_eks_nodes" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward to EKS NodePort range for the API/transcode services"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  from_port                    = 30000
  to_port                      = 32767
  ip_protocol                  = "tcp"
}

# ---------------------------------------------------------------------------
# Origin streaming fleet (EC2 / ASG)
# ---------------------------------------------------------------------------

resource "aws_security_group" "streaming" {
  name        = "${local.name_prefix}-streaming-sg"
  description = "Origin streaming servers: accept only ALB traffic"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-streaming-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "streaming_from_alb" {
  security_group_id            = aws_security_group.streaming.id
  description                  = "TLS-terminated segment requests from the ALB"
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8443
  to_port                      = 8443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "streaming_node_exporter" {
  security_group_id            = aws_security_group.streaming.id
  description                  = "Prometheus node_exporter scrape from EKS monitoring pods"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  from_port                    = 9100
  to_port                      = 9100
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "streaming_to_aurora" {
  security_group_id            = aws_security_group.streaming.id
  description                  = "Entitlement lookups against Aurora PostgreSQL"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "streaming_https_out" {
  security_group_id = aws_security_group.streaming.id
  description       = "S3 content fetch, SSM, CloudWatch, package repos via VPC endpoints/NAT"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# ---------------------------------------------------------------------------
# EKS worker nodes
# ---------------------------------------------------------------------------

resource "aws_security_group" "eks_nodes" {
  name        = "${local.name_prefix}-eks-nodes-sg"
  description = "EKS managed node group workers"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name                                             = "${local.name_prefix}-eks-nodes-sg"
    "kubernetes.io/cluster/${local.name_prefix}-eks" = "owned"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "eks_nodes_self" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "Pod-to-pod and CNI traffic between worker nodes"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  ip_protocol                  = "-1"
}

resource "aws_vpc_security_group_ingress_rule" "eks_nodes_from_alb" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "NodePort traffic from the public ALB"
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 30000
  to_port                      = 32767
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "eks_nodes_from_control_plane" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "kubelet / metrics-server / webhooks from the EKS control plane"
  referenced_security_group_id = aws_security_group.eks_control_plane.id
  from_port                    = 1025
  to_port                      = 65535
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_https_out" {
  security_group_id = aws_security_group.eks_nodes.id
  description       = "ECR image pulls, EKS API, STS (IRSA) and AWS APIs"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_dns_udp" {
  security_group_id = aws_security_group.eks_nodes.id
  description       = "CoreDNS upstream resolution"
  cidr_ipv4         = var.vpc_cidr
  from_port         = 53
  to_port           = 53
  ip_protocol       = "udp"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_dns_tcp" {
  security_group_id = aws_security_group.eks_nodes.id
  description       = "CoreDNS upstream resolution (TCP fallback)"
  cidr_ipv4         = var.vpc_cidr
  from_port         = 53
  to_port           = 53
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_self_out" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "Pod-to-pod egress between worker nodes"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  ip_protocol                  = "-1"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_to_aurora" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "Subscriber/entitlement API queries to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "eks_nodes_scrape_origin" {
  security_group_id            = aws_security_group.eks_nodes.id
  description                  = "Prometheus scrape of origin fleet node_exporter"
  referenced_security_group_id = aws_security_group.streaming.id
  from_port                    = 9100
  to_port                      = 9100
  ip_protocol                  = "tcp"
}

# ---------------------------------------------------------------------------
# EKS control plane (cluster security group)
# ---------------------------------------------------------------------------

resource "aws_security_group" "eks_control_plane" {
  name        = "${local.name_prefix}-eks-cp-sg"
  description = "EKS control plane cross-account ENIs"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-eks-cp-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "eks_cp_from_nodes" {
  security_group_id            = aws_security_group.eks_control_plane.id
  description                  = "kubelet and kubectl exec traffic from workers to the API server"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "eks_cp_to_nodes" {
  security_group_id            = aws_security_group.eks_control_plane.id
  description                  = "Control plane to kubelet / admission webhooks"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  from_port                    = 1025
  to_port                      = 65535
  ip_protocol                  = "tcp"
}

# ---------------------------------------------------------------------------
# Aurora PostgreSQL
# ---------------------------------------------------------------------------

resource "aws_security_group" "aurora" {
  name        = "${local.name_prefix}-aurora-sg"
  description = "Aurora PostgreSQL subscriber datastore"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-aurora-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_streaming" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from origin streaming fleet"
  referenced_security_group_id = aws_security_group.streaming.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_eks" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from EKS API/entitlement pods"
  referenced_security_group_id = aws_security_group.eks_nodes.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_lambda" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from VPC-attached automation Lambdas"
  referenced_security_group_id = aws_security_group.lambda.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

# Deliberately NO egress rule: Aurora never initiates outbound connections.
# The absence of an egress rule (an SG with zero egress rules denies all) is
# the control, and it is asserted in the compliance tests.

# ---------------------------------------------------------------------------
# Automation Lambdas (GuardDuty responder, traffic monitor, auditor)
# ---------------------------------------------------------------------------

resource "aws_security_group" "lambda" {
  name        = "${local.name_prefix}-lambda-sg"
  description = "VPC-attached security automation Lambda functions"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-lambda-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_egress_rule" "lambda_https_out" {
  security_group_id = aws_security_group.lambda.id
  description       = "EC2/NACL/GuardDuty/SNS API calls via VPC endpoints"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "lambda_to_aurora" {
  security_group_id            = aws_security_group.lambda.id
  description                  = "Write audit findings to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

# ---------------------------------------------------------------------------
# VPC interface endpoints
# ---------------------------------------------------------------------------

resource "aws_security_group" "vpc_endpoints" {
  name        = "${local.name_prefix}-vpce-sg"
  description = "Interface VPC endpoints (SSM, ECR, logs, KMS, STS)"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-vpce-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "vpce_from_vpc" {
  security_group_id = aws_security_group.vpc_endpoints.id
  description       = "HTTPS from workloads inside the VPC only"
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# ---------------------------------------------------------------------------
# Quarantine SG — the destination used by python/threat_response.py
#
# Zero ingress, zero egress: a compromised instance moved into this group is
# fully network-isolated but stays running for live forensics (memory capture
# via SSM is unaffected because SSM uses the pre-existing session channel only
# if it was already open; otherwise responders use an EBS snapshot).
# ---------------------------------------------------------------------------

resource "aws_security_group" "quarantine" {
  name        = "${local.name_prefix}-quarantine-sg"
  description = "Forensic isolation: no ingress, no egress. Applied by automated threat response."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name    = "${local.name_prefix}-quarantine-sg"
    Purpose = "incident-response-isolation"
  }

  lifecycle {
    create_before_destroy = true
  }
}
