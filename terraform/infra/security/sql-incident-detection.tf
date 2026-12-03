variable "sql_detector_binding" {
  description = "Reviewed DEV detector inputs from the native network and SQL commissioning owners."
  type = object({
    image_uri            = string
    vpc_id               = string
    private_subnet_ids   = set(string)
    sql_security_group   = string
    sql_server_name      = string
    sql_database         = string
    sql_ca_pem           = string
    secret_version       = string
    enabled              = optional(bool, false)
    interval_minutes     = optional(number, 1)
    consecutive_failures = optional(number, 2)
    readiness = optional(object({
      hostname       = string
      security_group = string
    }))
  })
  default  = null
  nullable = true

  validation {
    condition = var.sql_detector_binding == null ? true : (
      can(regex("^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/demo-dev-sql-incident-detector@sha256:[a-f0-9]{64}$", var.sql_detector_binding.image_uri)) &&
      can(regex("^vpc-[a-f0-9]{8,17}$", var.sql_detector_binding.vpc_id)) &&
      length(var.sql_detector_binding.private_subnet_ids) >= 2 &&
      alltrue([for subnet in var.sql_detector_binding.private_subnet_ids : can(regex("^subnet-[a-f0-9]{8,17}$", subnet))]) &&
      can(regex("^sg-[a-f0-9]{8,17}$", var.sql_detector_binding.sql_security_group)) &&
      var.sql_detector_binding.sql_server_name == "sql.demo.internal" &&
      can(regex("^[A-Za-z_][A-Za-z0-9_]{0,127}$", var.sql_detector_binding.sql_database)) &&
      length(var.sql_detector_binding.sql_ca_pem) <= 2300 &&
      can(regex("^-----BEGIN CERTIFICATE-----[\\r\\n]+[A-Za-z0-9+/=\\r\\n]+-----END CERTIFICATE-----[\\r\\n]*$", var.sql_detector_binding.sql_ca_pem)) &&
      can(regex("^[A-Za-z0-9-]{32,64}$", var.sql_detector_binding.secret_version)) &&
      contains(range(1, 16), var.sql_detector_binding.interval_minutes) &&
      contains(range(2, 7), var.sql_detector_binding.consecutive_failures) &&
      (var.sql_detector_binding.readiness == null ? true : (
        can(regex("^internal-[a-z0-9-]+\\.[a-z0-9-]+\\.elb\\.amazonaws\\.com$", var.sql_detector_binding.readiness.hostname)) &&
        can(regex("^sg-[a-f0-9]{8,17}$", var.sql_detector_binding.readiness.security_group))
      ))
    )
    error_message = "Supply a reviewed image digest, DEV private network, public CA, probe secret version and bounded schedule."
  }
}

locals {
  sql_detector_name      = "demo-dev-sql-incident-detector"
  sql_detector_arn       = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${local.sql_detector_name}"
  sql_detector_enabled   = !var.dev_cicd_installation_only && var.sql_detector_binding != null
  sql_detector_readiness = local.sql_detector_enabled ? var.sql_detector_binding.readiness : null
  sql_detector_log_group = "/aws/lambda/${local.sql_detector_name}"
  sql_detector_event_bus = "arn:aws:events:${var.aws_region}:${var.aws_account_id}:event-bus/default"
  sql_detector_tags = {
    Project     = "demo"
    Environment = "dev"
    ManagedBy   = "terraform"
    Owner       = "kendall"
  }
  sql_detector_network_actions = [
    "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
    "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
  ]
}

resource "aws_secretsmanager_secret" "dev_sql_detector" {
  count                   = var.dev_cicd_installation_only ? 0 : 1
  name                    = "demo/dev/db/sql-health-probe"
  description             = "Credential metadata for the dedicated read-only SQL probe login."
  recovery_window_in_days = 7
  tags                    = local.sql_detector_tags
}

resource "aws_ssm_document" "dev_sql_host_observation" {
  count           = local.sql_detector_enabled ? 1 : 0
  name            = "demo-dev-sql-host-observation"
  document_type   = "Command"
  document_format = "JSON"
  tags            = local.sql_detector_tags
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Observe systemd SQL and backup status without mutating the host."
    parameters = {
      IncludeCertificate = {
        type              = "String"
        default           = "false"
        allowedValues     = ["false", "true"]
        interpolationType = "ENV_VAR"
      }
    }
    mainSteps = [{
      action       = "aws:runShellScript"
      name         = "observeSqlHost"
      precondition = { StringEquals = ["platformType", "Linux"] }
      inputs = {
        timeoutSeconds = "15"
        runCommand     = ["python3 -I -B - <<'SQL_HOST_OBSERVATION'\n${local.sql_host_observation_source}\nprint(json.dumps(observe(os.getenv('SSM_IncludeCertificate') == 'true'), separators=(',', ':')))\nSQL_HOST_OBSERVATION"]
      }
    }]
  })
}

resource "aws_ecr_repository" "dev_sql_detector" {
  count                = var.dev_cicd_installation_only ? 0 : 1
  name                 = local.sql_detector_name
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
  tags = local.sql_detector_tags
}

resource "aws_ecr_repository_policy" "dev_sql_detector" {
  count      = var.dev_cicd_installation_only ? 0 : 1
  repository = aws_ecr_repository.dev_sql_detector[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ReadDetectorImage"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
      Condition = { ArnEquals = { "aws:SourceArn" = local.sql_detector_arn } }
    }]
  })
}

resource "aws_iam_role" "dev_sql_detector" {
  count = local.sql_detector_enabled ? 1 : 0
  name  = local.sql_detector_name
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

resource "aws_iam_role_policy" "dev_sql_detector" {
  count = local.sql_detector_enabled ? 1 : 0
  role  = aws_iam_role.dev_sql_detector[0].name
  name  = local.sql_detector_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadWriter"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:ConditionCheckItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["sql-primary"] }
          Null                        = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Sid      = "RecordObservations"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["sql-primary-detector"] }
          Null                        = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Sid      = "ReadProbeCredential"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_secretsmanager_secret.dev_sql_detector[0].arn
        Condition = {
          StringEquals = { "secretsmanager:VersionId" = var.sql_detector_binding.secret_version }
        }
      },
      {
        Sid       = "ObserveWriter"
        Effect    = "Allow"
        Action    = ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeAvailabilityZones", "ec2:DescribeVolumes", "cloudwatch:GetMetricData"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid      = "PublishIncident"
        Effect   = "Allow"
        Action   = "events:PutEvents"
        Resource = local.sql_detector_event_bus
        Condition = {
          "ForAllValues:StringEquals" = {
            "events:source"      = ["demo.sql-recovery"]
            "events:detail-type" = ["SQL Writer Incident"]
          }
          Null = { "events:source" = "false", "events:detail-type" = "false" }
        }
      },
      {
        Sid      = "WriteObservationLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.dev_sql_detector[0].arn}:*"
      },
      {
        Sid       = "ManageRuntimeNetworkInterfaces"
        Effect    = "Allow"
        Action    = local.sql_detector_network_actions
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid       = "DenyProbeNetworkInterfaceChanges"
        Effect    = "Deny"
        Action    = local.sql_detector_network_actions
        Resource  = "*"
        Condition = { ArnEquals = { "lambda:SourceFunctionArn" = local.sql_detector_arn } }
      }
    ]
  })
}

resource "aws_security_group" "dev_sql_detector" {
  count       = local.sql_detector_enabled ? 1 : 0
  name        = local.sql_detector_name
  description = "Egress for the private SQL incident detector."
  vpc_id      = var.sql_detector_binding.vpc_id
  tags        = merge(local.sql_detector_tags, { Name = local.sql_detector_name })
}

resource "aws_vpc_security_group_egress_rule" "dev_sql_detector_sql" {
  count                        = local.sql_detector_enabled ? 1 : 0
  security_group_id            = aws_security_group.dev_sql_detector[0].id
  referenced_security_group_id = var.sql_detector_binding.sql_security_group
  ip_protocol                  = "tcp"
  from_port                    = 1433
  to_port                      = 1433
  tags                         = local.sql_detector_tags
}

resource "aws_security_group_rule" "dev_sql_detector_sql" {
  count                    = local.sql_detector_enabled ? 1 : 0
  type                     = "ingress"
  security_group_id        = var.sql_detector_binding.sql_security_group
  source_security_group_id = aws_security_group.dev_sql_detector[0].id
  protocol                 = "tcp"
  from_port                = 1433
  to_port                  = 1433
}

resource "aws_vpc_security_group_egress_rule" "dev_sql_detector_aws_https" {
  count             = local.sql_detector_enabled ? 1 : 0
  security_group_id = aws_security_group.dev_sql_detector[0].id
  description       = "Regional AWS APIs through existing private subnet egress."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  tags              = local.sql_detector_tags
}

resource "aws_vpc_security_group_egress_rule" "dev_sql_detector_readiness" {
  count                        = local.sql_detector_readiness == null ? 0 : 1
  security_group_id            = aws_security_group.dev_sql_detector[0].id
  referenced_security_group_id = local.sql_detector_readiness.security_group
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  tags                         = local.sql_detector_tags
}

resource "aws_security_group_rule" "dev_sql_detector_readiness" {
  count                    = local.sql_detector_readiness == null ? 0 : 1
  type                     = "ingress"
  security_group_id        = local.sql_detector_readiness.security_group
  source_security_group_id = aws_security_group.dev_sql_detector[0].id
  protocol                 = "tcp"
  from_port                = 8080
  to_port                  = 8080
}

resource "aws_cloudwatch_log_group" "dev_sql_detector" {
  count             = local.sql_detector_enabled ? 1 : 0
  name              = local.sql_detector_log_group
  retention_in_days = 14
  tags              = local.sql_detector_tags
}

resource "aws_cloudwatch_event_rule" "dev_sql_detector" {
  count               = local.sql_detector_enabled ? 1 : 0
  name                = local.sql_detector_name
  description         = "Schedule read-only checks of the registered DEV SQL writer."
  schedule_expression = var.sql_detector_binding.interval_minutes == 1 ? "rate(1 minute)" : "rate(${var.sql_detector_binding.interval_minutes} minutes)"
  state               = var.sql_detector_binding.enabled ? "ENABLED" : "DISABLED"
  tags                = local.sql_detector_tags
}

resource "aws_lambda_function" "dev_sql_detector" {
  count                          = local.sql_detector_enabled ? 1 : 0
  function_name                  = local.sql_detector_name
  role                           = aws_iam_role.dev_sql_detector[0].arn
  package_type                   = "Image"
  image_uri                      = var.sql_detector_binding.image_uri
  architectures                  = ["x86_64"]
  memory_size                    = 512
  timeout                        = 25
  reserved_concurrent_executions = 1
  tags                           = local.sql_detector_tags

  vpc_config {
    subnet_ids         = var.sql_detector_binding.private_subnet_ids
    security_group_ids = [aws_security_group.dev_sql_detector[0].id]
  }

  environment {
    variables = {
      SQL_DETECTOR_ACCOUNT           = var.aws_account_id
      SQL_DETECTOR_RULE_ARN          = aws_cloudwatch_event_rule.dev_sql_detector[0].arn
      SQL_DETECTOR_BUS               = local.sql_detector_event_bus
      SQL_DETECTOR_TABLE_ARN         = local.sql_writer_authority_table_arn
      SQL_DETECTOR_VPC               = var.sql_detector_binding.vpc_id
      SQL_DETECTOR_SECRET_ARN        = aws_secretsmanager_secret.dev_sql_detector[0].arn
      SQL_DETECTOR_SECRET_VERSION    = var.sql_detector_binding.secret_version
      SQL_DETECTOR_SERVER_NAME       = var.sql_detector_binding.sql_server_name
      SQL_DETECTOR_DATABASE          = var.sql_detector_binding.sql_database
      SQL_DETECTOR_CA_PEM            = var.sql_detector_binding.sql_ca_pem
      SQL_DETECTOR_INTERVAL          = tostring(var.sql_detector_binding.interval_minutes)
      SQL_DETECTOR_FAILURES          = tostring(var.sql_detector_binding.consecutive_failures)
      SQL_DIAGNOSIS_DOCUMENT         = aws_ssm_document.dev_sql_host_observation[0].name
      SQL_DIAGNOSIS_DOCUMENT_VERSION = aws_ssm_document.dev_sql_host_observation[0].latest_version
      SQL_DETECTOR_READINESS_URL     = local.sql_detector_readiness == null ? "" : "http://${local.sql_detector_readiness.hostname}:8080/ready"
    }
  }

  lifecycle {
    precondition {
      condition     = startswith(var.sql_detector_binding.image_uri, "${aws_ecr_repository.dev_sql_detector[0].repository_url}@sha256:")
      error_message = "The approved digest must come from this environment's detector repository."
    }
  }

  depends_on = [
    aws_iam_role_policy.dev_sql_detector, aws_ecr_repository_policy.dev_sql_detector,
    aws_security_group_rule.dev_sql_detector_sql, aws_security_group_rule.dev_sql_detector_readiness,
    aws_vpc_security_group_egress_rule.dev_sql_detector_sql, aws_vpc_security_group_egress_rule.dev_sql_detector_readiness,
    aws_vpc_security_group_egress_rule.dev_sql_detector_aws_https,
  ]
}

resource "aws_lambda_permission" "dev_sql_detector_schedule" {
  count         = local.sql_detector_enabled ? 1 : 0
  statement_id  = "AllowSqlDetectorSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.dev_sql_detector[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.dev_sql_detector[0].arn
}

resource "aws_cloudwatch_event_target" "dev_sql_detector" {
  count = local.sql_detector_enabled ? 1 : 0
  rule  = aws_cloudwatch_event_rule.dev_sql_detector[0].name
  arn   = aws_lambda_function.dev_sql_detector[0].arn
  retry_policy {
    maximum_event_age_in_seconds = 60
    maximum_retry_attempts       = 0
  }
  depends_on = [aws_lambda_permission.dev_sql_detector_schedule]
}

output "dev_sql_detector_secret_arn" {
  description = "Publish the probe credential out of band and bind its exact version in the detector."
  value       = one(aws_secretsmanager_secret.dev_sql_detector[*].arn)
}

output "dev_sql_detector_repository_url" {
  description = "Immutable image repository for the independently published SQL detector."
  value       = one(aws_ecr_repository.dev_sql_detector[*].repository_url)
}

output "dev_sql_incident_diagnosis" {
  description = "Entry point and pinned read-only SSM document for the future diagnosis workflow."
  value = local.sql_detector_enabled ? {
    function_arn     = aws_lambda_function.dev_sql_detector[0].arn
    document_arn     = aws_ssm_document.dev_sql_host_observation[0].arn
    document_name    = aws_ssm_document.dev_sql_host_observation[0].name
    document_version = aws_ssm_document.dev_sql_host_observation[0].latest_version
  } : null
}
