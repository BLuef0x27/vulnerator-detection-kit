variable "aws_region" {
  description = "AWS region to deploy the decoys and alerting into."
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email address that receives canary alerts (SNS email subscription; confirm it from your inbox after apply)."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "cloudtrail_log_group_name" {
  description = "Name of an EXISTING CloudWatch Logs log group that receives your CloudTrail management events (and, ideally, data events so FilterLogEvents is captured)."
  type        = string
}

variable "decoy_user_name" {
  description = "Name of the zero-privilege decoy IAM user."
  type        = string
  default     = "svc-backup-prod-legacy"
}

variable "decoy_secret_name" {
  description = "Name of the decoy Secrets Manager secret."
  type        = string
  default     = "prod/payment-gateway/api-key"
}

variable "create_access_key" {
  description = "Create an access key for the decoy user to plant in lures. The secret key is stored in Terraform state: use an encrypted remote backend."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags applied to every resource. Keep them bland so the decoys look like real infrastructure."
  type        = map(string)
  default = {
    Environment = "prod"
    Team        = "platform"
  }
}
