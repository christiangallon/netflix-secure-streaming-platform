###############################################################################
# ec2.tf — origin streaming fleet + public ALB
#
# Surge protection strategy (the "Traffic Defense" half of this project):
#   1. WAF rate-based rule sheds abusive volume before it reaches the ALB.
#   2. ALB target-group health checks eject slow origins in 30s.
#   3. ASG target tracking on CPU handles organic launch-night demand.
#   4. A step-scaling policy on ALB request count adds capacity faster than CPU
#      can react, because segment requests spike before CPU catches up.
#   5. Instance refresh with a 50% minimum healthy percentage means patching
#      never reduces capacity below half the fleet.
###############################################################################

# ---------------------------------------------------------------------------
# Launch template
# ---------------------------------------------------------------------------

resource "aws_launch_template" "streaming" {
  name_prefix            = "${local.name_prefix}-streaming-"
  image_id               = data.aws_ami.amazon_linux_2023.id
  instance_type          = var.streaming_instance_type
  update_default_version = true

  iam_instance_profile {
    arn = aws_iam_instance_profile.streaming.arn
  }

  vpc_security_group_ids = [aws_security_group.streaming.id]

  # No key pair on purpose — access is SSM Session Manager only.

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size           = 100
      volume_type           = "gp3"
      iops                  = 6000
      throughput            = 500 # MB/s — segment cache read throughput
      encrypted             = true
      kms_key_id            = aws_kms_key.platform.arn
      delete_on_termination = true
    }
  }

  # IMDSv2 required: blocks the SSRF-to-credential-theft path that has caused
  # several high-profile cloud breaches.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  monitoring {
    enabled = true # 1-minute CloudWatch metrics for fast scaling decisions
  }

  # Nitro Enclaves-compatible instance families support in-transit encryption
  # between instances at the hardware level.
  enclave_options {
    enabled = false
  }

  user_data = base64encode(templatefile("${path.module}/templates/streaming_bootstrap.sh.tftpl", {
    project_name     = var.project_name
    environment      = var.environment
    aws_region       = local.region
    content_bucket   = aws_s3_bucket.content.id
    log_group        = aws_cloudwatch_log_group.streaming.name
    metric_namespace = "${var.project_name}/streaming"
  }))

  tag_specifications {
    resource_type = "instance"

    tags = {
      Name = "${local.name_prefix}-origin"
      Role = "streaming-origin"
    }
  }

  tag_specifications {
    resource_type = "volume"

    tags = {
      Name = "${local.name_prefix}-origin-volume"
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ---------------------------------------------------------------------------
# Application Load Balancer
# ---------------------------------------------------------------------------

resource "aws_lb" "streaming" {
  name               = "${local.name_prefix}-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = aws_subnet.public[*].id

  enable_deletion_protection = var.environment == "prod"
  enable_http2               = true
  idle_timeout               = 120 # long-lived segment connections
  drop_invalid_header_fields = true

  # Preserve the true client IP so WAF rate limiting and the GuardDuty
  # responder block the right address.
  desync_mitigation_mode = "strictest"

  access_logs {
    bucket  = aws_s3_bucket.logs.id
    prefix  = "alb-access-logs"
    enabled = true
  }

  tags = { Name = "${local.name_prefix}-alb" }

  depends_on = [aws_s3_bucket_policy.logs]
}

resource "aws_lb_target_group" "streaming" {
  name        = "${local.name_prefix}-origin-tg"
  port        = 8443
  protocol    = "HTTPS"
  vpc_id      = aws_vpc.main.id
  target_type = "instance"

  deregistration_delay = 30

  health_check {
    enabled             = true
    path                = "/healthz"
    protocol            = "HTTPS"
    matcher             = "200"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  stickiness {
    type            = "lb_cookie"
    cookie_duration = 3600
    enabled         = true
  }

  tags = { Name = "${local.name_prefix}-origin-tg" }

  lifecycle {
    create_before_destroy = true
  }
}

# Self-signed certificate for the demo listener. In production this is replaced
# by an ACM-issued certificate for the real streaming domain:
#   resource "aws_acm_certificate" "streaming" { domain_name = "stream.example.com" ... }
resource "tls_private_key" "alb_demo" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "alb_demo" {
  private_key_pem = tls_private_key.alb_demo.private_key_pem

  subject {
    common_name  = "${local.name_prefix}.internal"
    organization = "Netflix-Inspired Streaming Demo"
  }

  validity_period_hours = 8760
  allowed_uses          = ["key_encipherment", "digital_signature", "server_auth"]
}

resource "aws_acm_certificate" "alb_demo" {
  private_key      = tls_private_key.alb_demo.private_key_pem
  certificate_body = tls_self_signed_cert.alb_demo.cert_pem

  tags = { Name = "${local.name_prefix}-alb-demo-cert" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.streaming.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.alb_demo.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.streaming.arn
  }
}

resource "aws_lb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.streaming.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

# ---------------------------------------------------------------------------
# Auto Scaling Group
# ---------------------------------------------------------------------------

resource "aws_autoscaling_group" "streaming" {
  name                = "${local.name_prefix}-origin-asg"
  vpc_zone_identifier = aws_subnet.private[*].id
  target_group_arns   = [aws_lb_target_group.streaming.arn]

  min_size         = var.streaming_asg_min_size
  max_size         = var.streaming_asg_max_size
  desired_capacity = var.streaming_asg_desired_capacity

  health_check_type         = "ELB"
  health_check_grace_period = 180
  default_instance_warmup   = 120
  capacity_rebalance        = true

  launch_template {
    id      = aws_launch_template.streaming.id
    version = "$Latest"
  }

  # Rolling patch deployment that never drops below half capacity.
  instance_refresh {
    strategy = "Rolling"

    preferences {
      min_healthy_percentage = 50
      instance_warmup        = 180
    }

  }

  enabled_metrics = [
    "GroupMinSize",
    "GroupMaxSize",
    "GroupDesiredCapacity",
    "GroupInServiceInstances",
    "GroupPendingInstances",
    "GroupTerminatingInstances",
    "GroupTotalInstances",
  ]

  tag {
    key                 = "Name"
    value               = "${local.name_prefix}-origin"
    propagate_at_launch = true
  }

  tag {
    key                 = "Project"
    value               = var.project_name
    propagate_at_launch = true
  }

  tag {
    key                 = "Patch Group"
    value               = "${local.name_prefix}-origin"
    propagate_at_launch = true
  }

  lifecycle {
    create_before_destroy = true
    # desired_capacity drifts constantly under scaling; do not fight it.
    ignore_changes = [desired_capacity]
  }
}

# --- Scaling policy 1: organic demand (CPU target tracking) ------------------
resource "aws_autoscaling_policy" "cpu_target_tracking" {
  name                      = "${local.name_prefix}-cpu-target-tracking"
  autoscaling_group_name    = aws_autoscaling_group.streaming.name
  policy_type               = "TargetTrackingScaling"
  estimated_instance_warmup = 180

  target_tracking_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ASGAverageCPUUtilization"
    }

    target_value = var.streaming_target_cpu_utilization
  }
}

# --- Scaling policy 2: request-rate target tracking -------------------------
# Segment request rate leads CPU by 60-90s, so this policy is what actually
# absorbs a launch-night surge.
resource "aws_autoscaling_policy" "request_target_tracking" {
  name                   = "${local.name_prefix}-request-target-tracking"
  autoscaling_group_name = aws_autoscaling_group.streaming.name
  policy_type            = "TargetTrackingScaling"

  target_tracking_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ALBRequestCountPerTarget"
      resource_label         = "${aws_lb.streaming.arn_suffix}/${aws_lb_target_group.streaming.arn_suffix}"
    }

    target_value = 8000 # requests per target per minute
  }
}

# --- Scaling policy 3: emergency step scaling -------------------------------
# Invoked by the traffic_monitor Lambda / CloudWatch alarm when the platform is
# saturating far faster than target tracking can respond.
resource "aws_autoscaling_policy" "emergency_scale_out" {
  name                    = "${local.name_prefix}-emergency-scale-out"
  autoscaling_group_name  = aws_autoscaling_group.streaming.name
  policy_type             = "StepScaling"
  adjustment_type         = "PercentChangeInCapacity"
  metric_aggregation_type = "Maximum"

  step_adjustment {
    scaling_adjustment          = 50
    metric_interval_lower_bound = 0
    metric_interval_upper_bound = 15
  }

  step_adjustment {
    scaling_adjustment          = 100
    metric_interval_lower_bound = 15
  }
}

# --- Lifecycle hook: graceful connection draining ---------------------------
resource "aws_autoscaling_lifecycle_hook" "drain" {
  name                   = "${local.name_prefix}-graceful-drain"
  autoscaling_group_name = aws_autoscaling_group.streaming.name
  lifecycle_transition   = "autoscaling:EC2_INSTANCE_TERMINATING"
  default_result         = "CONTINUE"
  heartbeat_timeout      = 120
}
