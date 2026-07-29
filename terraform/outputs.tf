###############################################################################
# outputs.tf
#
# Outputs are grouped by consumer:
#   * operators      — endpoints and console links used during an incident
#   * ansible        — values consumed by ansible/inventory/hosts.yml
#   * kubernetes     — values substituted into kubernetes/*.yaml
#   * verification   — the exact CLI commands used to prove controls are live
###############################################################################

# ---------------------------------------------------------------------------
# Deployment context
# ---------------------------------------------------------------------------

# Exported so the Ansible and kubectl steps can source the region from state
# instead of relying on whatever happens to be in the caller's AWS profile —
# a mismatch there silently targets the wrong account's resources.
output "aws_region" {
  description = "Region the platform was deployed into."
  value       = var.aws_region
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

output "vpc_id" {
  description = "ID of the streaming VPC."
  value       = aws_vpc.main.id
}

output "vpc_cidr" {
  description = "CIDR block of the streaming VPC."
  value       = aws_vpc.main.cidr_block
}

output "public_subnet_ids" {
  description = "Public subnets (ALB, NAT gateways)."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnets (origin fleet, EKS nodes, Lambdas)."
  value       = aws_subnet.private[*].id
}

output "isolated_subnet_ids" {
  description = "Isolated subnets (Aurora, no internet route)."
  value       = aws_subnet.isolated[*].id
}

output "private_nacl_id" {
  description = "Private-tier NACL. Rules 1-99 are written by the GuardDuty auto-block responder."
  value       = aws_network_acl.private.id
}

output "quarantine_security_group_id" {
  description = "Zero-ingress/zero-egress SG applied by python/threat_response.py during isolation."
  value       = aws_security_group.quarantine.id
}

# ---------------------------------------------------------------------------
# Streaming edge
# ---------------------------------------------------------------------------

output "streaming_endpoint" {
  description = "Public HTTPS endpoint for the streaming edge."
  value       = "https://${aws_lb.streaming.dns_name}"
}

output "alb_arn_suffix" {
  description = "ALB ARN suffix (used in CloudWatch metric dimensions)."
  value       = aws_lb.streaming.arn_suffix
}

output "target_group_arn" {
  description = "Origin target group ARN. Exported so the Ansible rolling play can drain a node before reconfiguring it (see ansible/playbooks/streaming_server.yml)."
  value       = aws_lb_target_group.streaming.arn
}

output "autoscaling_group_name" {
  description = "Origin fleet Auto Scaling group name."
  value       = aws_autoscaling_group.streaming.name
}

output "waf_web_acl_arn" {
  description = "ARN of the WAFv2 web ACL protecting the streaming edge."
  value       = aws_wafv2_web_acl.streaming.arn
}

output "waf_blocklist_ip_set_id" {
  description = "IP set ID used for operational L7 blocking."
  value       = aws_wafv2_ip_set.blocklist.id
}

# ---------------------------------------------------------------------------
# EKS
# ---------------------------------------------------------------------------

output "eks_cluster_name" {
  description = "EKS cluster name."
  value       = aws_eks_cluster.main.name
}

output "eks_cluster_endpoint" {
  description = "EKS API server endpoint (private unless explicitly allow-listed)."
  value       = aws_eks_cluster.main.endpoint
}

output "eks_oidc_provider_arn" {
  description = "IAM OIDC provider ARN backing IRSA."
  value       = aws_iam_openid_connect_provider.eks.arn
}

output "irsa_streaming_role_arn" {
  description = "Role ARN to annotate onto the streaming-api ServiceAccount."
  value       = aws_iam_role.irsa_streaming.arn
}

output "kubeconfig_command" {
  description = "Command to configure kubectl against this cluster."
  value       = "aws eks update-kubeconfig --region ${local.region} --name ${aws_eks_cluster.main.name}"
}

# ---------------------------------------------------------------------------
# Data tier
# ---------------------------------------------------------------------------

output "aurora_writer_endpoint" {
  description = "Aurora writer endpoint (isolated subnets only)."
  value       = aws_rds_cluster.aurora.endpoint
}

output "aurora_reader_endpoint" {
  description = "Aurora reader endpoint for entitlement read fan-out."
  value       = aws_rds_cluster.aurora.reader_endpoint
}

output "aurora_secret_arn" {
  description = "Secrets Manager ARN holding the Aurora master credentials."
  value       = aws_secretsmanager_secret.aurora_master.arn
}

# ---------------------------------------------------------------------------
# Storage & keys
# ---------------------------------------------------------------------------

output "content_bucket" {
  description = "S3 bucket holding premium streaming content (SSE-KMS, versioned, private)."
  value       = aws_s3_bucket.content.id
}

output "logs_bucket" {
  description = "S3 bucket holding flow logs, ALB access logs and S3 access logs."
  value       = aws_s3_bucket.logs.id
}

output "kms_key_arn" {
  description = "Platform customer-managed KMS key."
  value       = aws_kms_key.platform.arn
}

# ---------------------------------------------------------------------------
# Detection & response
# ---------------------------------------------------------------------------

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.main.id
}

output "security_alerts_topic_arn" {
  description = "SNS topic receiving HIGH/CRITICAL findings and all platform alarms."
  value       = aws_sns_topic.security_alerts.arn
}

output "lambda_functions" {
  description = "Deployed security automation functions."
  value = {
    guardduty_processor    = aws_lambda_function.guardduty_processor.function_name
    traffic_monitor        = aws_lambda_function.traffic_monitor.function_name
    content_access_auditor = aws_lambda_function.content_access_auditor.function_name
    threat_response        = aws_lambda_function.threat_response.function_name
  }
}

output "dashboard_url" {
  description = "CloudWatch dashboard for the streaming platform."
  value       = "https://${local.region}.console.aws.amazon.com/cloudwatch/home?region=${local.region}#dashboards:name=${aws_cloudwatch_dashboard.streaming.dashboard_name}"
}

output "incident_responder_role_arn" {
  description = "Break-glass role for live incident response (MFA required)."
  value       = aws_iam_role.incident_responder.arn
}

# ---------------------------------------------------------------------------
# Ansible integration
# ---------------------------------------------------------------------------

output "ansible_dynamic_inventory_filter" {
  description = "Tag filter that ansible/inventory/hosts.yml uses to discover origin nodes."
  value       = "tag:Project=${var.project_name},tag:Role=streaming-origin"
}

# ---------------------------------------------------------------------------
# Verification commands — copy/paste evidence that controls are live
# ---------------------------------------------------------------------------

output "verification_commands" {
  description = "Commands that prove each control is actually enforced."

  value = {
    content_bucket_is_private = "aws s3api get-public-access-block --bucket ${aws_s3_bucket.content.id} --query PublicAccessBlockConfiguration"
    content_bucket_encrypted  = "aws s3api get-bucket-encryption --bucket ${aws_s3_bucket.content.id}"
    guardduty_enabled         = "aws guardduty get-detector --detector-id ${aws_guardduty_detector.main.id} --query '{status:status,features:features[].{name:name,status:status}}'"
    waf_associated            = "aws wafv2 get-web-acl-for-resource --resource-arn ${aws_lb.streaming.arn} --query 'WebACL.Name'"
    aurora_not_public         = "aws rds describe-db-instances --query 'DBInstances[?DBClusterIdentifier==`${aws_rds_cluster.aurora.cluster_identifier}`].{id:DBInstanceIdentifier,public:PubliclyAccessible,encrypted:StorageEncrypted}'"
    aurora_tls_forced         = "aws rds describe-db-cluster-parameters --db-cluster-parameter-group-name ${aws_rds_cluster_parameter_group.aurora.name} --query 'Parameters[?ParameterName==`rds.force_ssl`].ParameterValue'"
    eks_secrets_encrypted     = "aws eks describe-cluster --name ${aws_eks_cluster.main.name} --query 'cluster.encryptionConfig'"
    eks_endpoint_private      = "aws eks describe-cluster --name ${aws_eks_cluster.main.name} --query 'cluster.resourcesVpcConfig.{public:endpointPublicAccess,private:endpointPrivateAccess}'"
    imdsv2_required           = "aws ec2 describe-launch-template-versions --launch-template-id ${aws_launch_template.streaming.id} --versions '$Latest' --query 'LaunchTemplateVersions[0].LaunchTemplateData.MetadataOptions'"
    nacl_autoblock_entries    = "aws ec2 describe-network-acls --network-acl-ids ${aws_network_acl.private.id} --query 'NetworkAcls[0].Entries[?RuleNumber<`100`]'"
    flow_logs_active          = "aws ec2 describe-flow-logs --filter Name=resource-id,Values=${aws_vpc.main.id} --query 'FlowLogs[].{dest:LogDestination,status:FlowLogStatus,traffic:TrafficType}'"
    quarantine_sg_is_empty    = "aws ec2 describe-security-groups --group-ids ${aws_security_group.quarantine.id} --query 'SecurityGroups[0].{ingress:IpPermissions,egress:IpPermissionsEgress}'"
    # Should return an empty list. Any output at all means an SSH path was
    # reintroduced into the VPC and the SSM-only access model is broken.
    no_ssh_ingress_anywhere = "aws ec2 describe-security-groups --filters Name=vpc-id,Values=${aws_vpc.main.id} --query 'SecurityGroups[?IpPermissions[?FromPort==`22`]].GroupId'"
    containment_dry_run     = "aws lambda invoke --function-name ${aws_lambda_function.threat_response.function_name} --payload '{\"instance_id\":\"i-REPLACE\",\"reason\":\"containment rehearsal\"}' --cli-binary-format raw-in-base64-out /dev/stdout"
  }
}
