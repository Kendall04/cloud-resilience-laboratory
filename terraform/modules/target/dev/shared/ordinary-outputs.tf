output "alerts_topic_arn" {
  value       = aws_sns_topic.alerts.arn
  description = "SNS topic ARN for CloudWatch alarm notifications"
}

output "alerts_email_configured" {
  value       = nonsensitive(var.alert_email != null)
  description = "Configured is not confirmed delivery; pending SNS confirmation cannot receive email"
}

output "alerts_kms_key_arn" {
  value       = aws_kms_key.alerts.arn
  description = "Customer-managed alerts key ARN for the SQL incident coordinator binding."
}
