variable "sql_tls_root_publisher_arn" {
  description = "Temporary same-account IAM role for the first public DEV SQL root publication."
  type        = string
  default     = null
  validation {
    condition     = var.sql_tls_root_publisher_arn == null || can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.sql_tls_root_publisher_arn))
    error_message = "Use an exact IAM role ARN."
  }
}

variable "sql_tls_issuer" {
  description = "Reviewed Lambda bundle and already-published exact public CA manifest."
  type = object({
    archive_path          = string
    archive_sha256_base64 = string
    table_arn             = string
    manifest_bucket       = string
    manifest_key          = string
    manifest_version      = string
    manifest_sha256       = string
    leaf_days             = optional(number, 90)
  })
  default = null
  validation {
    condition = var.sql_tls_issuer == null ? true : (
      # An absolute path on Linux or Windows, as the gateway package path accepts (C:/... or C:\...).
      can(regex("^(/|[A-Za-z]:[/\\\\])[A-Za-z0-9._/\\\\-]+[.]zip$", var.sql_tls_issuer.archive_path)) &&
      can(regex("^[A-Za-z0-9+/]{43}=$", var.sql_tls_issuer.archive_sha256_base64)) &&
      can(regex("^sql-trust/dev/[A-Za-z0-9._-]+[.]json$", var.sql_tls_issuer.manifest_key)) &&
      can(regex("^[a-f0-9]{64}$", var.sql_tls_issuer.manifest_sha256)) &&
      length(var.sql_tls_issuer.manifest_version) > 0 && var.sql_tls_issuer.manifest_version != "null" &&
      var.sql_tls_issuer.leaf_days >= 1 && var.sql_tls_issuer.leaf_days <= 365 &&
      floor(var.sql_tls_issuer.leaf_days) == var.sql_tls_issuer.leaf_days
    )
    error_message = "Supply an immutable public DEV manifest and reviewed issuer archive."
  }
}

variable "sql_tls_probe_secret_arn" {
  description = "Existing coordinator health-probe credential metadata ARN, without a secret value."
  type        = string
  default     = null
}

variable "sql_tls_issuer_log_retention_days" {
  description = "Days that CloudWatch keeps the DEV SQL TLS issuer's Lambda log events."
  type        = number
  default     = 14
  nullable    = false
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90], var.sql_tls_issuer_log_retention_days)
    error_message = "Use a CloudWatch Logs retention of 1, 3, 5, 7, 14, 30, 60 or 90 days."
  }
}

locals {
  sql_tls_enabled = !var.dev_cicd_installation_only
  sql_tls_live    = local.sql_tls_enabled && var.sql_tls_issuer != null
  sql_tls_name    = "demo-dev-sql-tls-issuer"
  sql_tls_tags    = { Project = "demo", Environment = "dev", ManagedBy = "terraform", Owner = "kendall" }
}

resource "aws_iam_role" "dev_sql_tls_issuer" {
  count = local.sql_tls_enabled ? 1 : 0
  name  = local.sql_tls_name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = local.sql_tls_tags
}

resource "aws_kms_key" "dev_sql_tls_ca" {
  count                    = local.sql_tls_enabled ? 1 : 0
  description              = "DEV SQL root X.509 signing key"
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
  tags                     = local.sql_tls_tags
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{ Sid = "AccountAdministration", Effect = "Allow",
      Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:root" }, Action = "kms:*", Resource = "*" }],
      [{ Sid = "RestrictSigningPrincipals", Effect = "Deny", Principal = "*", Action = "kms:Sign", Resource = "*",
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = compact([
          aws_iam_role.dev_sql_tls_issuer[0].arn, var.sql_tls_root_publisher_arn
      ]) } } }],
      [{ Sid = "RestrictSigningAlgorithm", Effect = "Deny", Principal = "*", Action = "kms:Sign", Resource = "*",
      Condition = { StringNotEquals = { "kms:SigningAlgorithm" = "RSASSA_PKCS1_V1_5_SHA_256" } } }],
      [for grant in [
        { Sid       = "ReadPublicKeyForPublication", Effect = "Allow",
          Principal = { AWS = var.sql_tls_root_publisher_arn },
        Action = ["kms:DescribeKey", "kms:GetPublicKey"], Resource = "*" },
        { Sid       = "SignRootDuringPublication", Effect = "Allow",
          Principal = { AWS = var.sql_tls_root_publisher_arn }, Action = "kms:Sign", Resource = "*",
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "RSASSA_PKCS1_V1_5_SHA_256" } } }
      ] : grant if var.sql_tls_root_publisher_arn != null]
    )
  })
  lifecycle {
    precondition {
      condition     = var.aws_region == "us-east-1" && (var.sql_tls_root_publisher_arn == null ? true : startswith(var.sql_tls_root_publisher_arn, "arn:aws:iam::${var.aws_account_id}:role/"))
      error_message = "SQL TLS publication is limited to the DEV account in us-east-1."
    }
  }
}

resource "aws_ssm_document" "dev_sql_tls" {
  count           = local.sql_tls_enabled ? 1 : 0
  name            = "demo-dev-sql-tls"
  document_type   = "Command"
  document_format = "JSON"
  content         = file("${path.module}/sql-tls.ssm.json")
  tags            = local.sql_tls_tags
}

resource "aws_cloudwatch_log_group" "dev_sql_tls_issuer" {
  count             = local.sql_tls_live ? 1 : 0
  name              = "/aws/lambda/${local.sql_tls_name}"
  retention_in_days = var.sql_tls_issuer_log_retention_days
  tags              = local.sql_tls_tags
}

resource "aws_iam_role_policy" "dev_sql_tls_issuer" {
  count = local.sql_tls_live ? 1 : 0
  name  = "sql-tls-issuance"
  role  = aws_iam_role.dev_sql_tls_issuer[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["kms:DescribeKey", "kms:GetPublicKey"], Resource = aws_kms_key.dev_sql_tls_ca[0].arn },
      { Effect = "Allow", Action = "kms:Sign", Resource = aws_kms_key.dev_sql_tls_ca[0].arn,
      Condition = { StringEquals = { "kms:SigningAlgorithm" = "RSASSA_PKCS1_V1_5_SHA_256" } } },
      { Effect = "Allow", Action = "dynamodb:GetItem", Resource = var.sql_tls_issuer.table_arn,
        Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-primary", "sql-lifecycle", "sql-tls-auth#*", "sql-tls-issue#*"] },
      Null = { "dynamodb:LeadingKeys" = "false" } } },
      { Effect = "Allow", Action = "dynamodb:PutItem", Resource = var.sql_tls_issuer.table_arn,
        Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-tls-issue#*"] },
      Null = { "dynamodb:LeadingKeys" = "false" } } },
      { Effect = "Allow", Action = "s3:GetObjectVersion", Resource = "arn:aws:s3:::${var.sql_tls_issuer.manifest_bucket}/${var.sql_tls_issuer.manifest_key}",
      Condition = { StringEquals = { "s3:VersionId" = var.sql_tls_issuer.manifest_version } } },
      { Effect = "Allow", Action = ["ssm:ListCommands", "ssm:GetCommandInvocation"], Resource = "*",
      Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } } },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"],
      Resource = "${aws_cloudwatch_log_group.dev_sql_tls_issuer[0].arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "dev_sql_tls_issuer" {
  count            = local.sql_tls_live ? 1 : 0
  function_name    = local.sql_tls_name
  role             = aws_iam_role.dev_sql_tls_issuer[0].arn
  handler          = "issuer.handler"
  runtime          = "python3.13"
  timeout          = 45
  memory_size      = 256
  filename         = var.sql_tls_issuer.archive_path
  source_code_hash = var.sql_tls_issuer.archive_sha256_base64
  publish          = true
  tags             = local.sql_tls_tags
  depends_on       = [aws_iam_role_policy.dev_sql_tls_issuer]
  environment {
    variables = {
      SQL_TLS_ACCOUNT         = var.aws_account_id
      SQL_TLS_TABLE_ARN       = var.sql_tls_issuer.table_arn
      SQL_TLS_KEY_ARN         = aws_kms_key.dev_sql_tls_ca[0].arn
      SQL_TLS_BUCKET          = var.sql_tls_issuer.manifest_bucket
      SQL_TLS_OBJECT_KEY      = var.sql_tls_issuer.manifest_key
      SQL_TLS_OBJECT_VERSION  = var.sql_tls_issuer.manifest_version
      SQL_TLS_MANIFEST_SHA256 = var.sql_tls_issuer.manifest_sha256
      SQL_TLS_LEAF_DAYS       = tostring(var.sql_tls_issuer.leaf_days)
    }
  }
  lifecycle {
    precondition {
      condition = (
        var.sql_tls_root_publisher_arn == null &&
        var.sql_tls_issuer.table_arn == "arn:aws:dynamodb:${var.aws_region}:${var.aws_account_id}:table/demo-dev-data-sql-writer-authority" &&
        filebase64sha256(var.sql_tls_issuer.archive_path) == var.sql_tls_issuer.archive_sha256_base64
      )
      error_message = "Revoke the publisher and bind the existing writer table and exact reviewed Lambda ZIP."
    }
  }
}

resource "aws_iam_role_policy" "dev_sql_probe_credential" {
  count = local.sql_tls_enabled && var.sql_tls_probe_secret_arn != null ? 1 : 0
  name  = "dev-sql-health-probe-credential"
  role  = "demo-dev-data-sql-ec2-role"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = var.sql_tls_probe_secret_arn }]
  })
  lifecycle {
    precondition {
      condition     = can(regex("^arn:aws:secretsmanager:${var.aws_region}:${var.aws_account_id}:secret:demo/dev/db/sql-health-probe-[A-Za-z0-9]{6}$", var.sql_tls_probe_secret_arn))
      error_message = "Use the existing coordinator's exact SQL probe secret ARN."
    }
  }
}

output "dev_sql_tls" {
  description = "Public identifiers for the DEV SQL TLS deployment binding."
  value = local.sql_tls_enabled ? {
    key_arn              = aws_kms_key.dev_sql_tls_ca[0].arn
    document_name        = aws_ssm_document.dev_sql_tls[0].name
    document_version     = aws_ssm_document.dev_sql_tls[0].latest_version
    document_sha256      = aws_ssm_document.dev_sql_tls[0].hash
    issuer_qualified_arn = one(aws_lambda_function.dev_sql_tls_issuer[*].qualified_arn)
  } : null
}
