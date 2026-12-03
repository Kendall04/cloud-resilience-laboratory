locals {
  sql_monitor_schedule = merge(local.sql_service_recovery_installed ? {
    review = { interval = "rate(30 minutes)", operation = "reviewSqlCoordinator" }
    # Fixed times, not rate(1 day): the renewal must read the same day's observation of the current writer.
    tls = { interval = "cron(0 6 * * ? *)", operation = "checkWriterTls" }
    } : {}, local.sql_replacement_installed ? {
    # Backup Health reads S3 with the restore reader, so it needs the reviewed replacement binding.
    backups = { interval = "rate(30 minutes)", operation = "checkSqlBackups" }
    } : {}, local.sql_tls_maintenance_enabled ? {
    # A due certificate is renewed by the next run; one that is not due ends without effects.
    renew = { interval = "cron(30 6 * * ? *)", operation = "renewWriterTls" }
  } : {})
}

resource "aws_cloudwatch_event_rule" "dev_sql_monitor" {
  for_each            = local.sql_monitor_schedule
  name                = "${local.sql_coordinator_name}-${each.key}"
  description         = "Run SQL coordinator operator checks on the existing Standard workflow."
  schedule_expression = each.value.interval
  tags                = local.sql_detector_tags
}

resource "aws_cloudwatch_event_target" "dev_sql_monitor" {
  for_each  = local.sql_monitor_schedule
  rule      = aws_cloudwatch_event_rule.dev_sql_monitor[each.key].name
  target_id = "SqlCoordinatorMonitoring"
  arn       = aws_sfn_state_machine.dev_sql_coordinator[0].arn
  role_arn  = aws_iam_role.dev_sql_coordinator_event[0].arn
  input_transformer {
    input_paths    = { time = "$.time" }
    input_template = "{\"operation\":\"${each.value.operation}\",\"scheduledAt\":<time>}"
  }
  retry_policy {
    maximum_event_age_in_seconds = 300
    maximum_retry_attempts       = 1
  }
  depends_on = [aws_iam_role_policy.dev_sql_coordinator_event, aws_iam_role_policy_attachment.dev_sql_monitor]
}

resource "aws_iam_policy" "dev_sql_monitor" {
  count = local.sql_service_recovery_installed ? 1 : 0
  # Managed: the gateway role's inline policies would exceed IAM's 10,240-character aggregate.
  name = "demo-dev-sql-coordinator-monitoring"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "dynamodb:Query"
        Resource  = "${local.sql_writer_authority_table_arn}/index/incident-status"
        Condition = { StringEquals = { "dynamodb:Select" = "ALL_PROJECTED_ATTRIBUTES" } }
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:GetItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-incident#*", "sql-lifecycle", "sql-primary-detector", "sql-tls-health"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:ConditionCheckItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["sql-primary"] }
          Null                        = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-monitor-notice#*", "sql-tls-health", "sql-backup-health"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:UpdateItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-incident#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
          StringEquals              = { "dynamodb:EnclosingOperation" = "TransactWriteItems" }
        }
      },
      {
        Effect   = "Allow"
        Action   = "states:DescribeExecution"
        Resource = "arn:aws:states:${var.aws_region}:${var.aws_account_id}:execution:${local.sql_coordinator_name}:*"
      }
    ]
  })

  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy_attachment" "dev_sql_monitor" {
  count      = length(aws_iam_policy.dev_sql_monitor)
  role       = aws_iam_role.dev_sql_service_recovery[0].name
  policy_arn = aws_iam_policy.dev_sql_monitor[0].arn
}

resource "aws_iam_role_policy" "dev_sql_monitor_operator" {
  count = local.sql_service_recovery_installed && local.sql_lifecycle_operator ? 1 : 0
  name  = "demo-dev-sql-incident-timeline"
  role  = "TerragruntDemoDevOperator"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "states:GetExecutionHistory"
        Resource = "arn:aws:states:${var.aws_region}:${var.aws_account_id}:execution:${local.sql_coordinator_name}:*"
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:GetItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = [
            "sql-incident#*", "sql-monitor-notice#*", "sql-operation#*", "sql-tls-health", "sql-backup-health", "sql-primary"
          ] }
          Null = { "dynamodb:LeadingKeys" = "false" }
        }
      }
    ]
  })
}

# Backup Health publishes BackupUnhealthy from each check. A missing datapoint means no check ran, so it
# also alarms; the OK transition reports recovery. CloudWatch notifies only on state changes.
resource "aws_cloudwatch_metric_alarm" "dev_sql_backup_health" {
  count               = local.sql_replacement_installed ? 1 : 0
  alarm_name          = "${local.sql_coordinator_name}-backup-health"
  alarm_description   = "No verified, recent SQL backup for the active writer, or Backup Health stopped reporting. Read sql-backup-health."
  namespace           = "DemoDev/SqlRecovery"
  metric_name         = "BackupUnhealthy"
  dimensions          = { Environment = "dev" }
  statistic           = "Maximum"
  period              = 1800
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [local.sql_coordinator_alerts_arn]
  ok_actions          = [local.sql_coordinator_alerts_arn]
  tags                = local.sql_detector_tags
}
