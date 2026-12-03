variable "sql_backup_retention_days" {
  description = "Days that current SQL backup run objects are retained before S3 Lifecycle expires them."
  type        = number
  default     = 7
  nullable    = false

  validation {
    condition     = var.sql_backup_retention_days >= 2 && var.sql_backup_retention_days <= 30 && floor(var.sql_backup_retention_days) == var.sql_backup_retention_days
    error_message = "Retain SQL backups for a whole number of days between 2 and 30."
  }
}

variable "sql_backup_max_age_hours" {
  description = "Maximum backup age for automatic recovery admission. Older points need an explicit coordinator decision."
  type        = number
  default     = 4
  nullable    = false

  validation {
    condition     = var.sql_backup_max_age_hours >= 1 && var.sql_backup_max_age_hours <= 24 && floor(var.sql_backup_max_age_hours) == var.sql_backup_max_age_hours
    error_message = "Use a whole number of hours between 1 and 24."
  }
}

variable "sql_backup_access_log_retention_days" {
  description = "Days that current S3 server access log objects for the SQL backup bucket are retained."
  type        = number
  default     = 7
  nullable    = false

  validation {
    condition     = var.sql_backup_access_log_retention_days >= 1 && var.sql_backup_access_log_retention_days <= 90 && floor(var.sql_backup_access_log_retention_days) == var.sql_backup_access_log_retention_days
    error_message = "Retain SQL backup access logs for a whole number of days between 1 and 90."
  }
}

locals {
  sql_backup_enabled    = !var.dev_cicd_installation_only
  sql_backup_prefix     = "terragrunt-demo/dev/sql-backups"
  sql_backup_runs       = "${local.sql_backup_prefix}/runs/"
  sql_backup_role       = "demo-dev-data-sql-ec2-role"
  sql_backup_tags       = { Project = "demo", Environment = "dev", ManagedBy = "terraform", Owner = "kendall" }
  sql_backup_log_prefix = "sql-backups/"
}

resource "aws_kms_key" "dev_sql_backups" {
  count                   = local.sql_backup_enabled ? 1 : 0
  description             = "DEV SQL native backup objects"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = local.sql_backup_tags
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "dev_sql_backups" {
  count         = local.sql_backup_enabled ? 1 : 0
  name          = "alias/demo-dev-sql-backups"
  target_key_id = aws_kms_key.dev_sql_backups[0].key_id
}

resource "aws_s3_bucket" "dev_sql_backups" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = "demo-dev-sql-backups-${var.aws_account_id}"
  tags   = local.sql_backup_tags
}

resource "aws_s3_bucket_public_access_block" "dev_sql_backups" {
  count                   = local.sql_backup_enabled ? 1 : 0
  bucket                  = aws_s3_bucket.dev_sql_backups[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "dev_sql_backups" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backups[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "dev_sql_backups" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backups[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "dev_sql_backups" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backups[0].id
  rule {
    # The producer sends this exact key with bucket keys disabled.
    bucket_key_enabled = false
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.dev_sql_backups[0].arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "dev_sql_backups" {
  count      = local.sql_backup_enabled ? 1 : 0
  bucket     = aws_s3_bucket.dev_sql_backups[0].id
  depends_on = [aws_s3_bucket_versioning.dev_sql_backups]

  rule {
    id     = "sql-backup-runs"
    status = "Enabled"
    filter {
      prefix = local.sql_backup_runs
    }
    expiration {
      days = var.sql_backup_retention_days
    }
    # An expired run stays readable as a noncurrent version for one more day.
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  rule {
    id     = "sql-backup-expired-markers"
    status = "Enabled"
    filter {
      prefix = local.sql_backup_runs
    }
    expiration {
      expired_object_delete_marker = true
    }
  }
}

resource "aws_s3_bucket_policy" "dev_sql_backups" {
  count      = local.sql_backup_enabled ? 1 : 0
  bucket     = aws_s3_bucket.dev_sql_backups[0].id
  depends_on = [aws_s3_bucket_public_access_block.dev_sql_backups]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.dev_sql_backups[0].arn, "${aws_s3_bucket.dev_sql_backups[0].arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyWrongEncryption"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*"
        Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" } }
      },
      {
        Sid       = "DenyWrongKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*"
        Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.dev_sql_backups[0].arn } }
      },
      {
        Sid       = "DenyOverwrite"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*"
        Condition = { StringNotEquals = { "s3:if-none-match" = "*" } }
      }
    ]
  })
}

# Server access logs for the backup bucket. Log delivery supports only SSE-S3
# destinations, and this bucket does not log itself.
resource "aws_s3_bucket" "dev_sql_backup_logs" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = "demo-dev-sql-backup-logs-${var.aws_account_id}"
  tags   = local.sql_backup_tags
}

resource "aws_s3_bucket_public_access_block" "dev_sql_backup_logs" {
  count                   = local.sql_backup_enabled ? 1 : 0
  bucket                  = aws_s3_bucket.dev_sql_backup_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "dev_sql_backup_logs" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backup_logs[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "dev_sql_backup_logs" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backup_logs[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "dev_sql_backup_logs" {
  count  = local.sql_backup_enabled ? 1 : 0
  bucket = aws_s3_bucket.dev_sql_backup_logs[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "dev_sql_backup_logs" {
  count      = local.sql_backup_enabled ? 1 : 0
  bucket     = aws_s3_bucket.dev_sql_backup_logs[0].id
  depends_on = [aws_s3_bucket_versioning.dev_sql_backup_logs]

  rule {
    id     = "sql-backup-access-logs"
    status = "Enabled"
    filter {
      prefix = local.sql_backup_log_prefix
    }
    expiration {
      days = var.sql_backup_access_log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  rule {
    id     = "sql-backup-access-log-expired-markers"
    status = "Enabled"
    filter {
      prefix = local.sql_backup_log_prefix
    }
    expiration {
      expired_object_delete_marker = true
    }
  }
}

resource "aws_s3_bucket_policy" "dev_sql_backup_logs" {
  count      = local.sql_backup_enabled ? 1 : 0
  bucket     = aws_s3_bucket.dev_sql_backup_logs[0].id
  depends_on = [aws_s3_bucket_public_access_block.dev_sql_backup_logs]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The only service principal allowed below is S3 log delivery.
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.dev_sql_backup_logs[0].arn, "${aws_s3_bucket.dev_sql_backup_logs[0].arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false", "aws:PrincipalIsAWSService" = "false" } }
      },
      {
        Sid       = "BackupBucketAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.dev_sql_backup_logs[0].arn}/${local.sql_backup_log_prefix}*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.aws_account_id }
          ArnEquals    = { "aws:SourceArn" = aws_s3_bucket.dev_sql_backups[0].arn }
        }
      }
    ]
  })
}

resource "aws_s3_bucket_logging" "dev_sql_backups" {
  count                 = local.sql_backup_enabled ? 1 : 0
  bucket                = aws_s3_bucket.dev_sql_backups[0].id
  expected_bucket_owner = var.aws_account_id
  target_bucket         = aws_s3_bucket.dev_sql_backup_logs[0].id
  target_prefix         = local.sql_backup_log_prefix
  depends_on            = [aws_s3_bucket_policy.dev_sql_backup_logs, aws_s3_bucket_ownership_controls.dev_sql_backup_logs, aws_s3_bucket_server_side_encryption_configuration.dev_sql_backup_logs, aws_s3_bucket_public_access_block.dev_sql_backup_logs]
}

resource "aws_iam_role_policy" "dev_sql_backup_storage" {
  count      = local.sql_backup_enabled ? 1 : 0
  name       = "dev-sql-backup-storage"
  role       = local.sql_backup_role
  depends_on = [module.protected_resources]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CreateEncryptedRuns"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*"
        Condition = {
          StringEquals = {
            "s3:x-amz-server-side-encryption"                = "aws:kms"
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.dev_sql_backups[0].arn
            "s3:if-none-match"                               = "*"
          }
        }
      },
      {
        Sid      = "ReadExactRunVersions"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*"
      },
      {
        Sid       = "ListRuns"
        Effect    = "Allow"
        Action    = "s3:ListBucket"
        Resource  = aws_s3_bucket.dev_sql_backups[0].arn
        Condition = { StringLike = { "s3:prefix" = "${local.sql_backup_runs}*" } }
      },
      {
        Sid      = "BackupKeyThroughS3"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = aws_kms_key.dev_sql_backups[0].arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com", "kms:CallerAccount" = var.aws_account_id }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${aws_s3_bucket.dev_sql_backups[0].arn}/${local.sql_backup_runs}*" }
        }
      }
    ]
  })
}

output "dev_sql_backups" {
  description = "Public SQL backup storage identifiers for the producer configuration and recovery binding."
  value = local.sql_backup_enabled ? {
    bucket             = aws_s3_bucket.dev_sql_backups[0].id
    prefix             = local.sql_backup_prefix
    key_arn            = aws_kms_key.dev_sql_backups[0].arn
    retention_days     = var.sql_backup_retention_days
    noncurrent_days    = 1
    max_age_seconds    = var.sql_backup_max_age_hours * 3600
    producer_role_name = local.sql_backup_role
    access_logs = {
      bucket         = aws_s3_bucket.dev_sql_backup_logs[0].id
      prefix         = local.sql_backup_log_prefix
      retention_days = var.sql_backup_access_log_retention_days
    }
  } : null
}
