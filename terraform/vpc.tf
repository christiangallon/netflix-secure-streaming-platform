###############################################################################
# vpc.tf — Zero-trust three-tier VPC
#
# Design principles
#   1. No workload that serves subscriber traffic has a public IP. The only
#      internet-facing entry point is the ALB in the public tier.
#   2. Aurora lives in an *isolated* tier with no route to a NAT gateway, so a
#      compromised database host cannot exfiltrate data outbound.
#   3. NACLs act as a stateless second layer behind security groups. They are
#      also the enforcement point the GuardDuty responder Lambda writes DENY
#      rules into (see python/guardduty_processor.py).
#   4. All flows are recorded: VPC Flow Logs land in S3 (Athena-queryable) with
#      a parallel CloudWatch Logs stream for real-time alarms.
###############################################################################

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${local.name_prefix}-vpc" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-igw" }
}

# ---------------------------------------------------------------------------
# Public tier — ALB + NAT gateways only
# ---------------------------------------------------------------------------

resource "aws_subnet" "public" {
  count = var.availability_zone_count

  vpc_id            = aws_vpc.main.id
  cidr_block        = local.public_subnet_cidrs[count.index]
  availability_zone = local.azs[count.index]

  # Public IPs are assigned explicitly by the ALB/NAT resources, never by
  # default — this prevents an accidentally launched instance from becoming
  # internet reachable.
  map_public_ip_on_launch = false

  tags = {
    Name                     = "${local.name_prefix}-public-${local.azs[count.index]}"
    Tier                     = "public"
    "kubernetes.io/role/elb" = "1"
  }
}

# ---------------------------------------------------------------------------
# Private tier — origin streaming EC2 fleet + EKS worker nodes
# ---------------------------------------------------------------------------

resource "aws_subnet" "private" {
  count = var.availability_zone_count

  vpc_id            = aws_vpc.main.id
  cidr_block        = local.private_subnet_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = {
    Name                              = "${local.name_prefix}-private-${local.azs[count.index]}"
    Tier                              = "private"
    "kubernetes.io/role/internal-elb" = "1"
  }
}

# ---------------------------------------------------------------------------
# Isolated tier — Aurora. No NAT route, no IGW route.
# ---------------------------------------------------------------------------

resource "aws_subnet" "isolated" {
  count = var.availability_zone_count

  vpc_id            = aws_vpc.main.id
  cidr_block        = local.isolated_subnet_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = {
    Name = "${local.name_prefix}-isolated-${local.azs[count.index]}"
    Tier = "isolated"
  }
}

# ---------------------------------------------------------------------------
# NAT gateways (egress for private tier: package updates, ECR, SSM)
# ---------------------------------------------------------------------------

resource "aws_eip" "nat" {
  count  = local.nat_gateway_count
  domain = "vpc"

  tags = { Name = "${local.name_prefix}-nat-eip-${count.index + 1}" }
}

resource "aws_nat_gateway" "main" {
  count = local.nat_gateway_count

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = { Name = "${local.name_prefix}-nat-${count.index + 1}" }

  depends_on = [aws_internet_gateway.main]
}

# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "${local.name_prefix}-rt-public" }
}

resource "aws_route_table_association" "public" {
  count = var.availability_zone_count

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  count = var.availability_zone_count

  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    # With per-AZ NAT each private subnet egresses through its own AZ; with a
    # shared NAT every subnet uses index 0.
    nat_gateway_id = var.enable_nat_gateway_per_az ? aws_nat_gateway.main[count.index].id : aws_nat_gateway.main[0].id
  }

  tags = { Name = "${local.name_prefix}-rt-private-${local.azs[count.index]}" }
}

resource "aws_route_table_association" "private" {
  count = var.availability_zone_count

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

# Isolated tier: intentionally only the implicit local route.
resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-rt-isolated"
    Note = "no-egress-by-design"
  }
}

resource "aws_route_table_association" "isolated" {
  count = var.availability_zone_count

  subnet_id      = aws_subnet.isolated[count.index].id
  route_table_id = aws_route_table.isolated.id
}

# ---------------------------------------------------------------------------
# VPC endpoints — keep S3/ECR/SSM/logs traffic off the public internet
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"

  route_table_ids = concat(
    aws_route_table.private[*].id,
    [aws_route_table.isolated.id],
  )

  tags = { Name = "${local.name_prefix}-vpce-s3" }
}

locals {
  interface_endpoints = {
    ssm            = "com.amazonaws.${local.region}.ssm"
    ssmmessages    = "com.amazonaws.${local.region}.ssmmessages"
    ec2messages    = "com.amazonaws.${local.region}.ec2messages"
    ecr_api        = "com.amazonaws.${local.region}.ecr.api"
    ecr_dkr        = "com.amazonaws.${local.region}.ecr.dkr"
    logs           = "com.amazonaws.${local.region}.logs"
    monitoring     = "com.amazonaws.${local.region}.monitoring"
    secretsmanager = "com.amazonaws.${local.region}.secretsmanager"
    kms            = "com.amazonaws.${local.region}.kms"
    sts            = "com.amazonaws.${local.region}.sts"
  }
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_endpoints

  vpc_id              = aws_vpc.main.id
  service_name        = each.value
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-${each.key}" }
}

###############################################################################
# Network ACLs — stateless defence in depth
###############################################################################

# --- Public NACL: only 80/443 inbound from the world -------------------------
resource "aws_network_acl" "public" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.public[*].id

  tags = { Name = "${local.name_prefix}-nacl-public" }
}

resource "aws_network_acl_rule" "public_in_https" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

resource "aws_network_acl_rule" "public_in_http" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 80
  to_port        = 80
}

# Return traffic for connections initiated from inside the VPC.
resource "aws_network_acl_rule" "public_in_ephemeral" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 120
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}

resource "aws_network_acl_rule" "public_out_all" {
  network_acl_id = aws_network_acl.public.id
  rule_number    = 100
  egress         = true
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}

# --- Private NACL: only VPC-internal ingress ---------------------------------
#
# Rule numbers 1-99 are RESERVED for the automated GuardDuty responder, which
# inserts DENY rules for malicious source IPs ahead of these ALLOW rules.
# `lifecycle.ignore_changes` is not needed because the Lambda writes discrete
# rules that Terraform does not manage.
resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.private[*].id

  tags = {
    Name          = "${local.name_prefix}-nacl-private"
    AutoBlockZone = "rules-1-99-managed-by-guardduty-responder"
  }
}

resource "aws_network_acl_rule" "private_in_vpc" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
}

resource "aws_network_acl_rule" "private_in_ephemeral" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}

resource "aws_network_acl_rule" "private_out_all" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = true
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}

# --- Isolated NACL: PostgreSQL from the private tier, nothing else -----------
resource "aws_network_acl" "isolated" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.isolated[*].id

  tags = { Name = "${local.name_prefix}-nacl-isolated" }
}

resource "aws_network_acl_rule" "isolated_in_postgres" {
  count = var.availability_zone_count

  network_acl_id = aws_network_acl.isolated.id
  rule_number    = 100 + count.index
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.private_subnet_cidrs[count.index]
  from_port      = 5432
  to_port        = 5432
}

# Aurora replies to clients on ephemeral ports; restricted to the VPC CIDR so
# there is no path to the internet even if a route were mistakenly added.
resource "aws_network_acl_rule" "isolated_out_ephemeral" {
  network_acl_id = aws_network_acl.isolated.id
  rule_number    = 100
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
  from_port      = 1024
  to_port        = 65535
}

###############################################################################
# VPC Flow Logs — S3 (forensics / Athena) + CloudWatch (real-time alarms)
###############################################################################

resource "aws_flow_log" "s3" {
  vpc_id                   = aws_vpc.main.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${aws_s3_bucket.logs.arn}/vpc-flow-logs/"
  max_aggregation_interval = 60

  destination_options {
    file_format                = "parquet"
    per_hour_partition         = true
    hive_compatible_partitions = true
  }

  tags = { Name = "${local.name_prefix}-flowlogs-s3" }
}

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/aws/vpc/${local.name_prefix}/flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn

  tags = { Name = "${local.name_prefix}-flowlogs-cw" }
}

resource "aws_flow_log" "cloudwatch" {
  vpc_id                   = aws_vpc.main.id
  traffic_type             = "REJECT" # only rejects, to keep volume/cost sane
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 60

  tags = { Name = "${local.name_prefix}-flowlogs-rejects" }
}
