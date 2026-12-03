variable "sql_coordinator_alerts_key_arn" {
  description = "ARN of the DEV Shared alerts topic's existing customer-managed key."
  type        = string
  default     = null

  validation {
    condition     = var.sql_coordinator_alerts_key_arn == null || can(regex("^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-f0-9-]{36}$", var.sql_coordinator_alerts_key_arn))
    error_message = "Supply the DEV Shared alerts KMS key ARN, including its key ID."
  }
}

locals {
  sql_coordinator_name       = "demo-dev-sql-incident-coordinator"
  sql_coordinator_arn        = "arn:aws:states:${var.aws_region}:${var.aws_account_id}:stateMachine:${local.sql_coordinator_name}"
  sql_coordinator_alerts_arn = "arn:aws:sns:${var.aws_region}:${var.aws_account_id}:demo-dev-shared-alerts"
  sql_coordinator_failure_metrics = merge({
    delivery = { namespace = "AWS/Events", metric = "FailedInvocations", dimension = "RuleName" }
    failed   = { namespace = "AWS/States", metric = "ExecutionsFailed", dimension = "StateMachineArn" }
    timeout  = { namespace = "AWS/States", metric = "ExecutionsTimedOut", dimension = "StateMachineArn" }
    aborted  = { namespace = "AWS/States", metric = "ExecutionsAborted", dimension = "StateMachineArn" }
    }, { for key, rule in aws_cloudwatch_event_rule.dev_sql_monitor :
    "delivery_${key}" => { namespace = "AWS/Events", metric = "FailedInvocations", dimension = "RuleName", rule = rule.name }
  })
}

resource "aws_cloudwatch_log_group" "dev_sql_coordinator" {
  count             = local.sql_detector_enabled ? 1 : 0
  name              = "/aws/vendedlogs/states/${local.sql_coordinator_name}"
  retention_in_days = 14
  tags              = local.sql_detector_tags
}

resource "aws_iam_role" "dev_sql_coordinator" {
  count = local.sql_detector_enabled ? 1 : 0
  name  = local.sql_coordinator_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "states.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnEquals    = { "aws:SourceArn" = local.sql_coordinator_arn }
      }
    }]
  })
  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy" "dev_sql_coordinator" {
  count = local.sql_detector_enabled ? 1 : 0
  role  = aws_iam_role.dev_sql_coordinator[0].name
  name  = local.sql_coordinator_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "InvokeReadOnlyDiagnosis"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.dev_sql_detector[0].arn
      },
      {
        Sid      = "JournalIncidents"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-incident#*", "sql-monitor-notice#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Sid      = "ReadHostObservation"
        Effect   = "Allow"
        Action   = ["ssm:GetCommandInvocation", "ssm:GetConnectionStatus"]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestedRegion" = var.aws_region }
        }
      },
      {
        Sid      = "UseReadOnlyHostDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = aws_ssm_document.dev_sql_host_observation[0].arn
      },
      {
        Sid       = "ObserveDevSqlInstances"
        Effect    = "Allow"
        Action    = "ssm:SendCommand"
        Resource  = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:instance/*"
        Condition = { StringEquals = local.sql_host_tags }
      },
      {
        Sid      = "NotifyOperators"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = local.sql_coordinator_alerts_arn
      },
      {
        Sid      = "EncryptOperatorNotification"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource = var.sql_coordinator_alerts_key_arn
        Condition = {
          StringEquals = {
            "kms:ViaService"                         = "sns.${var.aws_region}.amazonaws.com"
            "kms:EncryptionContext:aws:sns:topicArn" = local.sql_coordinator_alerts_arn
          }
        }
      },
      {
        Sid    = "DeliverWorkflowLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
          "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
          "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
        ]
        Resource = "*"
      },
      {
        Sid      = "WriteWorkflowLogEvents"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.dev_sql_coordinator[0].arn}:*"
      },
      ], local.sql_service_recovery_installed ? [{
        Sid      = "InvokeServiceRecoveryGateway"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.dev_sql_service_recovery[0].arn
    }] : [])
  })

  lifecycle {
    precondition {
      condition     = startswith(coalesce(var.sql_coordinator_alerts_key_arn, "unset"), "arn:aws:kms:${var.aws_region}:${var.aws_account_id}:key/")
      error_message = "Bind the DEV Shared alerts key from this account and region before installing the SQL coordinator."
    }
  }
}

resource "aws_sfn_state_machine" "dev_sql_coordinator" {
  count    = local.sql_detector_enabled ? 1 : 0
  name     = local.sql_coordinator_name
  role_arn = aws_iam_role.dev_sql_coordinator[0].arn
  type     = "STANDARD"
  definition = templatefile("${path.module}/sql-incident-coordinator.asl.json.tftpl", {
    account                  = var.aws_account_id
    region                   = var.aws_region
    table_name               = "demo-dev-data-sql-writer-authority"
    function_arn             = aws_lambda_function.dev_sql_detector[0].arn
    document_name            = aws_ssm_document.dev_sql_host_observation[0].name
    document_version         = aws_ssm_document.dev_sql_host_observation[0].latest_version
    alerts_topic_arn         = local.sql_coordinator_alerts_arn
    service_recovery_enabled = local.sql_service_recovery_enabled
    service_recovery_arn     = local.sql_service_recovery_installed ? aws_lambda_function.dev_sql_service_recovery[0].arn : aws_lambda_function.dev_sql_detector[0].arn
    ec2_observation_enabled  = local.sql_service_recovery_installed
    guest_reboot_enabled     = local.sql_guest_reboot_enabled
    replacement_enabled      = local.sql_replacement_enabled
    promotion_enabled        = local.sql_promotion_enabled
    lifecycle_enabled        = local.sql_lifecycle_enabled
    monitor_enabled          = local.sql_service_recovery_installed
  })
  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.dev_sql_coordinator[0].arn}:*"
    include_execution_data = false
    level                  = "ALL"
  }
  tags       = local.sql_detector_tags
  depends_on = [aws_iam_role_policy.dev_sql_coordinator, aws_iam_role_policy_attachment.dev_sql_lifecycle]
}

resource "aws_cloudwatch_event_rule" "dev_sql_coordinator" {
  count       = local.sql_detector_enabled ? 1 : 0
  name        = local.sql_coordinator_name
  description = "Route DEV SQL writer incidents to the Standard coordinator."
  state       = var.sql_detector_binding.enabled ? "ENABLED" : "DISABLED"
  event_pattern = jsonencode({
    source        = ["demo.sql-recovery"]
    "detail-type" = ["SQL Writer Incident"]
    account       = [var.aws_account_id]
    region        = [var.aws_region]
    detail = {
      schema      = ["sql-writer-incident.v2"]
      environment = ["dev"]
    }
  })
  tags = local.sql_detector_tags
}

resource "aws_iam_role" "dev_sql_coordinator_event" {
  count = local.sql_detector_enabled ? 1 : 0
  name  = "${local.sql_coordinator_name}-event"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "events.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnEquals    = { "aws:SourceArn" = concat(aws_cloudwatch_event_rule.dev_sql_coordinator[*].arn, values(aws_cloudwatch_event_rule.dev_sql_monitor)[*].arn) }
      }
    }]
  })
  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy" "dev_sql_coordinator_event" {
  count = local.sql_detector_enabled ? 1 : 0
  role  = aws_iam_role.dev_sql_coordinator_event[0].name
  name  = local.sql_coordinator_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "states:StartExecution"
      Resource = aws_sfn_state_machine.dev_sql_coordinator[0].arn
    }]
  })
}

resource "aws_cloudwatch_event_target" "dev_sql_coordinator" {
  count     = local.sql_detector_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.dev_sql_coordinator[0].name
  target_id = "SqlIncidentCoordinator"
  arn       = aws_sfn_state_machine.dev_sql_coordinator[0].arn
  role_arn  = aws_iam_role.dev_sql_coordinator_event[0].arn
  retry_policy {
    maximum_event_age_in_seconds = 120
    maximum_retry_attempts       = 2
  }
  depends_on = [aws_iam_role_policy.dev_sql_coordinator_event]
}

resource "aws_cloudwatch_metric_alarm" "dev_sql_coordinator_failure" {
  count               = local.sql_detector_enabled ? 1 : 0
  alarm_name          = "${local.sql_coordinator_name}-failure"
  alarm_description   = "SQL incident intake or execution failed. Inspect the coordinator history and incident journal."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.sql_coordinator_alerts_arn]
  tags                = local.sql_detector_tags
  metric_query {
    id          = "failures"
    expression  = join("+", sort(keys(local.sql_coordinator_failure_metrics)))
    return_data = true
  }
  dynamic "metric_query" {
    for_each = local.sql_coordinator_failure_metrics
    content {
      id          = metric_query.key
      return_data = false
      metric {
        namespace   = metric_query.value.namespace
        metric_name = metric_query.value.metric
        period      = 300
        stat        = "Sum"
        dimensions = {
          (metric_query.value.dimension) = metric_query.value.namespace == "AWS/Events" ? try(metric_query.value.rule, aws_cloudwatch_event_rule.dev_sql_coordinator[0].name) : aws_sfn_state_machine.dev_sql_coordinator[0].arn
        }
      }
    }
  }
}

output "dev_sql_incident_coordinator_arn" {
  description = "Standard workflow for DEV SQL incident coordination and explicit writer lifecycle."
  value       = one(aws_sfn_state_machine.dev_sql_coordinator[*].arn)
}
