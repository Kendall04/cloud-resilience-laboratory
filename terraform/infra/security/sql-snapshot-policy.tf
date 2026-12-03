variable "sql_snapshot_interval_hours" {
  description = "Interval between scheduled SQL data snapshots, in hours."
  type        = number
  default     = 2
  nullable    = false

  validation {
    condition     = contains([1, 2, 3, 4, 6, 8, 12, 24], var.sql_snapshot_interval_hours)
    error_message = "DLM supports 1, 2, 3, 4, 6, 8, 12 or 24 hours."
  }
}

variable "sql_snapshot_retention_days" {
  description = "Age-based retention for SQL data snapshots. The default is 24 hours."
  type        = number
  default     = 1
  nullable    = false

  validation {
    condition     = var.sql_snapshot_retention_days >= 1 && var.sql_snapshot_retention_days <= 36500 && floor(var.sql_snapshot_retention_days) == var.sql_snapshot_retention_days
    error_message = "DLM retention must be a whole number of days between 1 and 36500."
  }
}

variable "sql_snapshots_enabled" {
  description = "Whether DLM can schedule new SQL snapshots. Apply a reviewed disable before lab teardown."
  type        = bool
  default     = true
  nullable    = false
}

locals {
  sql_snapshot_target   = { SqlSnapshotTarget = "dev-active-sql-data" }
  sql_snapshot_marker   = { SqlSnapshotPolicy = "dev-sql-data" }
  sql_snapshot_schedule = "sql-data-crash-consistent"
}

resource "aws_dlm_lifecycle_policy" "sql_data" {
  count              = var.dev_cicd_installation_only ? 0 : 1
  description        = "DEV SQL active data volume snapshots"
  execution_role_arn = aws_iam_role.dev_sql_snapshots[count.index].arn
  state              = var.sql_snapshots_enabled ? "ENABLED" : "DISABLED"
  tags               = merge(aws_iam_role.dev_sql_snapshots[count.index].tags, local.sql_snapshot_marker)
  depends_on         = [aws_iam_role_policy.dev_sql_snapshots]

  policy_details {
    policy_type    = "EBS_SNAPSHOT_MANAGEMENT"
    resource_types = ["VOLUME"]
    target_tags    = local.sql_snapshot_target

    schedule {
      name        = local.sql_snapshot_schedule
      copy_tags   = true
      tags_to_add = local.sql_snapshot_marker

      create_rule {
        interval      = var.sql_snapshot_interval_hours
        interval_unit = "HOURS"
        times         = ["00:00"]
      }

      retain_rule {
        interval      = var.sql_snapshot_retention_days
        interval_unit = "DAYS"
      }
    }
  }
}

output "dev_sql_snapshots" {
  description = "DLM identity and exact selector for the SQL writer coordinator."
  value = one([for policy in aws_dlm_lifecycle_policy.sql_data : {
    policy_id      = policy.id
    schedule_name  = local.sql_snapshot_schedule
    target_tags    = local.sql_snapshot_target
    interval_hours = var.sql_snapshot_interval_hours
    retention_days = var.sql_snapshot_retention_days
  }])
}
