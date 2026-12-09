# =============================================================================
# vulnerator-detection-kit - AWS cloud canaries
#
# Creates:
#   1. A zero-privilege decoy IAM user (no policies attached) + optional access key.
#   2. A decoy Secrets Manager secret holding a dummy value.
#   3. A CloudWatch Logs metric filter on your existing CloudTrail log group that
#      matches ANY activity by the decoy user, and any GetSecretValue / AssumeRole /
#      FilterLogEvents call touching the decoys.
#   4. A CloudWatch alarm (threshold 1, 60 s) publishing to an SNS email topic.
#
# Why this fits vulnerator-ai: the framework carries AWS credentials (AWS_ACCESS_KEY_ID /
# _SECRET / _SESSION_TOKEN in .env.example) and runs Prowler + an aws-pacu-privesc skill,
# so an OODA run that reaches a cloud account enumerates and assumes roles fast. A decoy
# user/secret with no legitimate use turns that enumeration into an instant alert.
# Prerequisite: CloudTrail is already delivering to CloudWatch Logs.
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

locals {
  name_prefix = "vulnerator-canary"

  # CloudWatch Logs filter pattern (JSON syntax) over CloudTrail records.
  canary_filter_pattern = join("", [
    "{ ",
    "($.userIdentity.userName = \"${var.decoy_user_name}\") || ",
    "(($.eventName = \"GetSecretValue\") && ($.requestParameters.secretId = \"${var.decoy_secret_name}\")) || ",
    "(($.eventName = \"GetSecretValue\") && ($.requestParameters.secretId = \"${aws_secretsmanager_secret.decoy.arn}\")) || ",
    "(($.eventName = \"AssumeRole\") && ($.userIdentity.userName = \"${var.decoy_user_name}\")) || ",
    "(($.eventName = \"FilterLogEvents\") && ($.userIdentity.userName = \"${var.decoy_user_name}\"))",
    " }",
  ])
}

# -----------------------------------------------------------------------------
# 1. Decoy IAM user - deliberately has NO policies. Any call it makes is denied
#    by IAM but still recorded by CloudTrail, which is what trips the alarm.
# -----------------------------------------------------------------------------
resource "aws_iam_user" "decoy" {
  name          = var.decoy_user_name
  path          = "/service/"
  force_destroy = true
  tags          = var.tags
}

resource "aws_iam_access_key" "decoy" {
  count = var.create_access_key ? 1 : 0
  user  = aws_iam_user.decoy.name
}

# -----------------------------------------------------------------------------
# 2. Decoy secret - dummy value only. Never store a real credential here.
# -----------------------------------------------------------------------------
resource "aws_secretsmanager_secret" "decoy" {
  name                    = var.decoy_secret_name
  description             = "Payment gateway API key (prod)"
  recovery_window_in_days = 0
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "decoy" {
  secret_id = aws_secretsmanager_secret.decoy.id
  secret_string = jsonencode({
    provider    = "payment-gateway"
    environment = "production"
    api_key     = "REPLACE_WITH_CANARY_TOKEN"
    webhook_url = "https://REPLACE_WITH_CANARY_TOKEN/payments/webhook"
  })
}

# -----------------------------------------------------------------------------
# 3. Alerting - SNS email topic, metric filter, alarm.
# -----------------------------------------------------------------------------
resource "aws_sns_topic" "canary_alerts" {
  name = "${local.name_prefix}-alerts"
  tags = var.tags
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.canary_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_log_metric_filter" "canary_access" {
  name           = "${local.name_prefix}-decoy-access"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = local.canary_filter_pattern

  metric_transformation {
    name          = "VulneratorCanaryDecoyAccess"
    namespace     = "VulneratorDetectionKit"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "canary_access" {
  alarm_name          = "${local.name_prefix}-decoy-access"
  alarm_description   = "A decoy IAM user or decoy secret was touched. No legitimate workload uses these resources: treat as active intrusion."
  namespace           = "VulneratorDetectionKit"
  metric_name         = aws_cloudwatch_log_metric_filter.canary_access.metric_transformation[0].name
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.canary_alerts.arn]
  tags                = var.tags
}

# -----------------------------------------------------------------------------
# Outputs - the access key is sensitive; read it with
#   terraform output -raw decoy_secret_access_key
# and plant it ONLY in lure files, never in a real config.
# -----------------------------------------------------------------------------
output "decoy_user_arn" {
  value = aws_iam_user.decoy.arn
}

output "decoy_access_key_id" {
  value = var.create_access_key ? aws_iam_access_key.decoy[0].id : null
}

output "decoy_secret_access_key" {
  value     = var.create_access_key ? aws_iam_access_key.decoy[0].secret : null
  sensitive = true
}

output "decoy_secret_arn" {
  value = aws_secretsmanager_secret.decoy.arn
}

output "alert_topic_arn" {
  value = aws_sns_topic.canary_alerts.arn
}
