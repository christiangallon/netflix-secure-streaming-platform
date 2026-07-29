###############################################################################
# eks.tf — EKS control plane, managed node group, IRSA and addons
#
# Security posture:
#   * Private API endpoint by default (public access only if explicitly
#     allow-listed via var.eks_public_access_cidrs).
#   * Envelope encryption of Kubernetes Secrets with the platform CMK.
#   * All five control-plane log types shipped to CloudWatch.
#   * Nodes in private subnets, no public IPs, IMDSv2 required.
#   * Workload identity through IRSA (see iam.tf) — the node role holds only
#     what the kubelet and CNI need.
###############################################################################

resource "aws_cloudwatch_log_group" "eks" {
  name              = "/aws/eks/${local.name_prefix}-eks/cluster"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-eks-logs" }
}

resource "aws_eks_cluster" "main" {
  name     = "${local.name_prefix}-eks"
  role_arn = aws_iam_role.eks_cluster.arn
  version  = var.eks_cluster_version

  # API + ConfigMap: allows the aws-auth ConfigMap to keep working while access
  # entries become the primary authorization mechanism.
  access_config {
    authentication_mode                         = "API_AND_CONFIG_MAP"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    security_group_ids      = [aws_security_group.eks_control_plane.id]
    endpoint_private_access = true
    endpoint_public_access  = length(var.eks_public_access_cidrs) > 0
    public_access_cidrs     = length(var.eks_public_access_cidrs) > 0 ? var.eks_public_access_cidrs : null
  }

  # Kubernetes Secrets are encrypted with our CMK, not just the AWS-managed
  # default — required for most audit frameworks.
  encryption_config {
    provider {
      key_arn = aws_kms_key.platform.arn
    }

    resources = ["secrets"]
  }

  enabled_cluster_log_types = [
    "api",
    "audit",
    "authenticator",
    "controllerManager",
    "scheduler",
  ]

  kubernetes_network_config {
    ip_family         = "ipv4"
    service_ipv4_cidr = "172.20.0.0/16"
  }

  tags = { Name = "${local.name_prefix}-eks" }

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy,
    aws_cloudwatch_log_group.eks,
  ]
}

# ---------------------------------------------------------------------------
# Node group launch template — hardened AL2023 workers
# ---------------------------------------------------------------------------

resource "aws_launch_template" "eks_nodes" {
  name_prefix = "${local.name_prefix}-eks-node-"

  vpc_security_group_ids = [aws_security_group.eks_nodes.id]

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size           = 100
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = aws_kms_key.platform.arn
      delete_on_termination = true
    }
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
    # hop limit 2: the kubelet runs on the host, pods must NOT reach IMDS, so
    # the recommended EKS value is 1 for pod isolation. We keep 1 and rely on
    # IRSA for pod credentials.
    http_put_response_hop_limit = 1
  }

  monitoring {
    enabled = true
  }

  tag_specifications {
    resource_type = "instance"

    tags = {
      Name = "${local.name_prefix}-eks-node"
      Role = "eks-worker"
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_eks_node_group" "streaming" {
  cluster_name    = aws_eks_cluster.main.name
  node_group_name = "${local.name_prefix}-streaming-ng"
  node_role_arn   = aws_iam_role.eks_nodes.arn
  subnet_ids      = aws_subnet.private[*].id

  instance_types = var.eks_node_instance_types
  capacity_type  = "ON_DEMAND"
  ami_type       = "AL2023_x86_64_STANDARD"

  scaling_config {
    min_size     = var.eks_node_min_size
    max_size     = var.eks_node_max_size
    desired_size = var.eks_node_desired_size
  }

  # Surge upgrades keep pods scheduled while nodes are replaced.
  update_config {
    max_unavailable_percentage = 33
  }

  launch_template {
    id      = aws_launch_template.eks_nodes.id
    version = aws_launch_template.eks_nodes.latest_version
  }

  labels = {
    workload    = "streaming"
    environment = var.environment
  }

  tags = { Name = "${local.name_prefix}-streaming-ng" }

  depends_on = [
    aws_iam_role_policy_attachment.eks_node_worker,
    aws_iam_role_policy_attachment.eks_node_cni,
    aws_iam_role_policy_attachment.eks_node_ecr,
  ]

  lifecycle {
    ignore_changes = [scaling_config[0].desired_size]
  }
}

# ---------------------------------------------------------------------------
# Cluster addons
# ---------------------------------------------------------------------------

data "aws_eks_addon_version" "vpc_cni" {
  addon_name         = "vpc-cni"
  kubernetes_version = aws_eks_cluster.main.version
  most_recent        = true
}

resource "aws_eks_addon" "vpc_cni" {
  cluster_name                = aws_eks_cluster.main.name
  addon_name                  = "vpc-cni"
  addon_version               = data.aws_eks_addon_version.vpc_cni.version
  resolve_conflicts_on_update = "OVERWRITE"

  # NETWORK_POLICY_ENFORCING_MODE=strict makes the CNI deny pod traffic that no
  # NetworkPolicy explicitly permits — the zero-trust default for pods.
  configuration_values = jsonencode({
    enableNetworkPolicy = "true"
    env = {
      ENABLE_PREFIX_DELEGATION      = "true"
      WARM_PREFIX_TARGET            = "1"
      NETWORK_POLICY_ENFORCING_MODE = "strict"
      AWS_VPC_K8S_CNI_EXTERNALSNAT  = "false"
    }
  })

  tags = { Name = "${local.name_prefix}-addon-vpc-cni" }

  depends_on = [aws_eks_node_group.streaming]
}

resource "aws_eks_addon" "coredns" {
  cluster_name                = aws_eks_cluster.main.name
  addon_name                  = "coredns"
  resolve_conflicts_on_update = "OVERWRITE"

  configuration_values = jsonencode({
    replicaCount = 2
    resources = {
      requests = { cpu = "100m", memory = "128Mi" }
      limits   = { cpu = "200m", memory = "256Mi" }
    }
  })

  tags = { Name = "${local.name_prefix}-addon-coredns" }

  depends_on = [aws_eks_node_group.streaming]
}

resource "aws_eks_addon" "kube_proxy" {
  cluster_name                = aws_eks_cluster.main.name
  addon_name                  = "kube-proxy"
  resolve_conflicts_on_update = "OVERWRITE"

  tags = { Name = "${local.name_prefix}-addon-kube-proxy" }

  depends_on = [aws_eks_node_group.streaming]
}

resource "aws_eks_addon" "pod_identity" {
  cluster_name                = aws_eks_cluster.main.name
  addon_name                  = "eks-pod-identity-agent"
  resolve_conflicts_on_update = "OVERWRITE"

  tags = { Name = "${local.name_prefix}-addon-pod-identity" }

  depends_on = [aws_eks_node_group.streaming]
}

# ---------------------------------------------------------------------------
# EKS access entry for the break-glass incident responder role
# ---------------------------------------------------------------------------

resource "aws_eks_access_entry" "incident_responder" {
  cluster_name  = aws_eks_cluster.main.name
  principal_arn = aws_iam_role.incident_responder.arn
  type          = "STANDARD"

  tags = { Name = "${local.name_prefix}-access-incident-responder" }
}

resource "aws_eks_access_policy_association" "incident_responder_view" {
  cluster_name  = aws_eks_cluster.main.name
  principal_arn = aws_iam_role.incident_responder.arn
  policy_arn    = "arn:${local.partition}:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"

  access_scope {
    type = "cluster"
  }

  depends_on = [aws_eks_access_entry.incident_responder]
}
