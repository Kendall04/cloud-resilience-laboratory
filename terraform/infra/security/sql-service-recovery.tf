variable "sql_service_recovery_binding" {
  description = "Reviewed recovery gateway ZIP with separate enablement for SQL start and guest reboot."
  type = object({
    package_path             = string
    package_sha256           = string
    enabled                  = optional(bool, false)
    guest_reboot_enabled     = optional(bool, false)
    tls_renew_before_days    = optional(number, 30)
    tls_critical_before_days = optional(number, 7)
    # Backup Health: a verified backup older than this is stale; an authorized pause may add the allowance.
    backup_stale_minutes           = optional(number, 120)
    backup_pause_allowance_minutes = optional(number, 60)
    replacement = optional(object({
      enabled           = optional(bool, false)
      promotion_enabled = optional(bool, false)
      lifecycle_enabled = optional(bool, false)
      # Scheduled certificate renewal with the backup producer paused; needs the TLS plan in the manifest.
      tls_maintenance_enabled = optional(bool, false)
      manifest_path           = string
      manifest_sha256         = string
      document_path           = string
    }))
  })
  default = null

  validation {
    condition = var.sql_service_recovery_binding == null ? true : (
      can(regex("^(/|[A-Za-z]:[/\\\\]).+\\.zip$", var.sql_service_recovery_binding.package_path)) &&
      can(regex("^[A-Za-z0-9+/]{43}=$", var.sql_service_recovery_binding.package_sha256))
    )
    error_message = "Supply the absolute path and base64 SHA-256 of the reviewed gateway ZIP."
  }
  validation {
    condition = var.sql_service_recovery_binding == null ? true : (
      var.sql_service_recovery_binding.tls_critical_before_days >= 1 &&
      var.sql_service_recovery_binding.tls_renew_before_days <= 60 &&
      var.sql_service_recovery_binding.tls_critical_before_days < var.sql_service_recovery_binding.tls_renew_before_days &&
      floor(var.sql_service_recovery_binding.tls_renew_before_days) == var.sql_service_recovery_binding.tls_renew_before_days &&
      floor(var.sql_service_recovery_binding.tls_critical_before_days) == var.sql_service_recovery_binding.tls_critical_before_days
    )
    error_message = "TLS alert windows must be whole days and satisfy 1 <= critical < renew <= 60."
  }
  validation {
    condition = var.sql_service_recovery_binding == null ? true : (
      var.sql_service_recovery_binding.backup_stale_minutes >= 70 &&
      var.sql_service_recovery_binding.backup_stale_minutes <= 1440 &&
      var.sql_service_recovery_binding.backup_pause_allowance_minutes >= 0 &&
      var.sql_service_recovery_binding.backup_pause_allowance_minutes <= 240 &&
      floor(var.sql_service_recovery_binding.backup_stale_minutes) == var.sql_service_recovery_binding.backup_stale_minutes &&
      floor(var.sql_service_recovery_binding.backup_pause_allowance_minutes) == var.sql_service_recovery_binding.backup_pause_allowance_minutes
    )
    error_message = "Backup Health needs whole minutes: 70 <= stale <= 1440 (hourly producer) and 0 <= pause allowance <= 240."
  }
}

locals {
  sql_service_recovery_installed = local.sql_detector_enabled && var.sql_service_recovery_binding != null
  sql_service_recovery_enabled   = local.sql_service_recovery_installed ? var.sql_service_recovery_binding.enabled : false
  sql_guest_reboot_enabled       = local.sql_service_recovery_installed ? var.sql_service_recovery_binding.guest_reboot_enabled : false
  sql_service_recovery_name      = "demo-dev-sql-service-recovery"
  sql_host_observation_source    = replace(file("${path.module}/sql-host-observation.py"), "\r\n", "\n")
  sql_host_start_source          = replace(file("${path.module}/sql-host-service-start.py"), "\r\n", "\n")
  sql_host_reboot_source         = replace(file("${path.module}/sql-host-reboot.py"), "\r\n", "\n")
  sql_host_start_parameters = {
    InstanceId     = "^i-[a-f0-9]{17}$"
    ProvisioningId = "^[A-Za-z0-9._-]{1,128}$"
    DataVolumeId   = "^vol-[a-f0-9]{17}$"
    DispatchBefore = "^[0-9]{10}$"
  }
  sql_host_tags = {
    "ssm:resourceTag/Role"        = "sql"
    "ssm:resourceTag/Project"     = "demo"
    "ssm:resourceTag/Environment" = "dev"
  }
}

resource "aws_ssm_document" "dev_sql_guest_reboot" {
  count           = local.sql_service_recovery_installed ? 1 : 0
  name            = "demo-dev-sql-guest-reboot"
  document_type   = "Command"
  document_format = "JSON"
  tags            = local.sql_detector_tags
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Queue graceful reboot on the admitted boot under SQL host exclusion."
    parameters = {
      for name, pattern in merge(local.sql_host_start_parameters, {
        BootId = "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"
        }) : name => {
        type              = "String"
        allowedPattern    = pattern
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action       = "aws:runShellScript"
      name         = "rebootSqlGuest"
      precondition = { StringEquals = ["platformType", "Linux"] }
      inputs = {
        timeoutSeconds = "20"
        runCommand     = ["/usr/bin/python3 -I -B - <<'SQL_GUEST_REBOOT'\n${local.sql_host_observation_source}\n${local.sql_host_start_source}\n${local.sql_host_reboot_source}\nprint(json.dumps(guest_reboot(), separators=(',', ':')))\nSQL_GUEST_REBOOT"]
      }
    }]
  })
}

resource "aws_ssm_document" "dev_sql_service_start" {
  count           = local.sql_service_recovery_installed ? 1 : 0
  name            = "demo-dev-sql-service-start"
  document_type   = "Command"
  document_format = "JSON"
  tags            = local.sql_detector_tags
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Start the admitted SQL service under its host exclusion locks."
    parameters = {
      for name, pattern in local.sql_host_start_parameters : name => {
        type              = "String"
        allowedPattern    = pattern
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action       = "aws:runShellScript"
      name         = "startSqlService"
      precondition = { StringEquals = ["platformType", "Linux"] }
      inputs = {
        timeoutSeconds = "45"
        runCommand     = ["/usr/bin/python3 -I -B - <<'SQL_SERVICE_START'\n${local.sql_host_observation_source}\n${local.sql_host_start_source}\nprint(json.dumps(service_start(), separators=(',', ':')))\nSQL_SERVICE_START"]
      }
    }]
  })
}

resource "aws_cloudwatch_log_group" "dev_sql_service_recovery" {
  count             = local.sql_service_recovery_installed ? 1 : 0
  name              = "/aws/lambda/${local.sql_service_recovery_name}"
  retention_in_days = 14
  tags              = local.sql_detector_tags
}

resource "aws_iam_role" "dev_sql_service_recovery" {
  count = local.sql_service_recovery_installed ? 1 : 0
  name  = local.sql_service_recovery_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy_attachment" "dev_sql_service_recovery_authority" {
  count      = local.sql_service_recovery_installed ? 1 : 0
  role       = aws_iam_role.dev_sql_service_recovery[0].name
  policy_arn = aws_iam_policy.dev_sql_writer_authority[0].arn
}

resource "aws_iam_role_policy" "dev_sql_service_recovery" {
  count = local.sql_service_recovery_installed ? 1 : 0
  name  = local.sql_service_recovery_name
  role  = aws_iam_role.dev_sql_service_recovery[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "VerifyCurrentWriter"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.dev_sql_detector[0].arn
      },
      {
        Sid      = "UseServiceStartDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = aws_ssm_document.dev_sql_service_start[0].arn
      },
      {
        Sid      = "UseHostObservationDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = aws_ssm_document.dev_sql_host_observation[0].arn
      },
      {
        Sid       = "StartOnlyDevSqlHosts"
        Effect    = "Allow"
        Action    = "ssm:SendCommand"
        Resource  = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:instance/*"
        Condition = { StringEquals = local.sql_host_tags }
      },
      {
        Sid       = "ReadServiceCommand"
        Effect    = "Allow"
        Action    = ["ssm:GetCommandInvocation", "ssm:ListCommandInvocations"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid      = "WriteGatewayLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.dev_sql_service_recovery[0].arn}:*"
      },
      ], local.sql_guest_reboot_enabled ? [{
        Sid      = "UseGuestRebootDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = aws_ssm_document.dev_sql_guest_reboot[0].arn
    }] : [])
  })
}

resource "aws_lambda_function" "dev_sql_service_recovery" {
  count            = local.sql_service_recovery_installed ? 1 : 0
  function_name    = local.sql_service_recovery_name
  role             = aws_iam_role.dev_sql_service_recovery[0].arn
  runtime          = "python3.13"
  handler          = "sql_recovery.service_gateway.handler"
  filename         = var.sql_service_recovery_binding.package_path
  source_code_hash = var.sql_service_recovery_binding.package_sha256
  # The lifecycle and replacement flows build EC2, SSM, S3, KMS, DynamoDB, Route 53 and ECS clients per call;
  # at 256 MB warm invocations reached the limit and timed out or ran out of memory.
  memory_size = 1024
  timeout     = 40
  tags        = local.sql_detector_tags

  environment {
    variables = merge({
      SQL_RECOVERY_ACCOUNT               = var.aws_account_id
      SQL_RECOVERY_TABLE_ARN             = local.sql_writer_authority_table_arn
      SQL_RECOVERY_OBSERVER_ARN          = aws_lambda_function.dev_sql_detector[0].arn
      SQL_RECOVERY_DOCUMENT              = aws_ssm_document.dev_sql_service_start[0].name
      SQL_RECOVERY_DOCUMENT_VERSION      = aws_ssm_document.dev_sql_service_start[0].latest_version
      SQL_RECOVERY_EXECUTION_PREFIX      = "arn:aws:states:${var.aws_region}:${var.aws_account_id}:execution:${local.sql_coordinator_name}:"
      SQL_RECOVERY_INCIDENT_SECONDS      = tostring((var.sql_detector_binding.interval_minutes + 3) * 60)
      SQL_RECOVERY_ENABLED               = tostring(local.sql_service_recovery_enabled)
      SQL_RECOVERY_REBOOT_ENABLED        = tostring(local.sql_guest_reboot_enabled)
      SQL_RECOVERY_REBOOT_DOCUMENT       = aws_ssm_document.dev_sql_guest_reboot[0].name
      SQL_RECOVERY_REBOOT_VERSION        = aws_ssm_document.dev_sql_guest_reboot[0].latest_version
      SQL_RECOVERY_HOST_DOCUMENT         = aws_ssm_document.dev_sql_host_observation[0].name
      SQL_RECOVERY_HOST_VERSION          = aws_ssm_document.dev_sql_host_observation[0].latest_version
      SQL_TLS_RENEW_DAYS                 = tostring(var.sql_service_recovery_binding.tls_renew_before_days)
      SQL_TLS_CRITICAL_DAYS              = tostring(var.sql_service_recovery_binding.tls_critical_before_days)
      SQL_BACKUP_STALE_SECONDS           = tostring(var.sql_service_recovery_binding.backup_stale_minutes * 60)
      SQL_BACKUP_PAUSE_ALLOWANCE_SECONDS = tostring(var.sql_service_recovery_binding.backup_pause_allowance_minutes * 60)
      }, local.sql_replacement_installed ? {
      SQL_REPLACEMENT_ENABLED              = tostring(local.sql_replacement_enabled)
      SQL_PROMOTION_ENABLED                = tostring(local.sql_promotion_enabled)
      SQL_LIFECYCLE_ENABLED                = tostring(local.sql_lifecycle_enabled)
      SQL_TLS_MAINTENANCE_ENABLED          = tostring(local.sql_tls_maintenance_enabled)
      SQL_REPLACEMENT_MANIFEST_SHA256      = local.sql_replacement_binding.manifest_sha256
      SQL_REPLACEMENT_DOCUMENT_NAME        = aws_ssm_document.dev_sql_replacement[0].name
      SQL_REPLACEMENT_DOCUMENT_VERSION     = aws_ssm_document.dev_sql_replacement[0].latest_version
      SQL_REPLACEMENT_DOCUMENT_SHA256      = aws_ssm_document.dev_sql_replacement[0].hash
      SQL_REPLACEMENT_PROBE_SECRET_ARN     = aws_secretsmanager_secret.dev_sql_detector[0].arn
      SQL_REPLACEMENT_PROBE_SECRET_VERSION = var.sql_detector_binding.secret_version
    } : {})
  }

  lifecycle {
    precondition {
      condition     = try(filebase64sha256(var.sql_service_recovery_binding.package_path) == var.sql_service_recovery_binding.package_sha256, false)
      error_message = "The local gateway ZIP must match the reviewed hash."
    }
    precondition {
      condition = (!local.sql_service_recovery_enabled && !local.sql_guest_reboot_enabled && !local.sql_replacement_enabled) || (
        lower(var.sql_detector_binding.sql_database) == "demodb" &&
        var.sql_detector_binding.sql_server_name == "sql.demo.internal"
      )
      error_message = "Enable SQL recovery only with the shared DEV application database and certificate identity."
    }
  }

  depends_on = [
    aws_iam_role_policy.dev_sql_service_recovery,
    aws_iam_role_policy_attachment.dev_sql_service_recovery_authority,
    aws_iam_role_policy.dev_sql_replacement_read,
    aws_iam_role_policy_attachment.dev_sql_replacement_mutation,
    aws_iam_role_policy.dev_sql_replacement_backup,
    aws_iam_role_policy.dev_sql_replacement_tls,
    aws_iam_role_policy_attachment.dev_sql_promotion,
  ]
}
