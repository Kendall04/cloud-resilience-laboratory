locals {
  sql_lifecycle_enabled  = local.sql_replacement_installed ? local.sql_replacement_binding.lifecycle_enabled : false
  sql_lifecycle_operator = var.dev_operator_arn == "arn:aws:iam::${var.aws_account_id}:role/TerragruntDemoDevOperator"
  # Renewal reuses the lifecycle authority, the replacement document and the candidate TLS grants.
  sql_tls_maintenance_enabled = (local.sql_lifecycle_enabled && local.sql_replacement_enabled &&
  local.sql_replacement_tls != null) ? local.sql_replacement_binding.tls_maintenance_enabled : false
}

resource "aws_iam_policy" "dev_sql_lifecycle" {
  count = local.sql_lifecycle_enabled ? 1 : 0
  # Managed: the gateway role's inline policies would exceed IAM's 10,240-character aggregate.
  name = "demo-dev-sql-writer-lifecycle"

  lifecycle {
    precondition {
      condition = try(
        local.sql_lifecycle_operator && length(aws_dlm_lifecycle_policy.sql_data) == 1 &&
        can(regex("^Z[A-Z0-9]{1,31}$", local.sql_promotion.zone_id)) &&
        can(regex("^arn:aws:ecs:${var.aws_region}:${var.aws_account_id}:cluster/[A-Za-z0-9_-]+$", local.sql_promotion.cluster)) &&
        length(toset(local.sql_promotion.services)) == 2 &&
        alltrue([for service in local.sql_promotion.services :
        startswith(service, "${local.sql_promotion_ecs_arn}:service/${basename(local.sql_promotion.cluster)}/")]),
        false
      )
      error_message = "Bind the DEV operator, the SQL snapshot policy, private SQL zone and two services of the approved DEV ECS cluster."
    }
  }

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReserveLifecycleWithWriterCondition"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:ConditionCheckItem", "dynamodb:PutItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["sql-primary", "sql-lifecycle"] }
          Null                        = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Effect    = "Allow"
        Action    = "ec2:DescribeVolumesModifications"
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstanceAttribute", "ec2:TerminateInstances"]
        Resource = local.sql_replacement_candidate
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Project" = "demo", "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql"
          }
        }
      },
      {
        Effect   = "Allow"
        Action   = "ec2:DeleteVolume"
        Resource = local.sql_replacement_volume
        Condition = { StringEquals = {
          "aws:ResourceTag/Project" = "demo", "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql-data"
        } }
      },
      {
        Effect   = "Allow"
        Action   = "ec2:DeleteTags"
        Resource = local.sql_replacement_volume
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Project" = "demo", "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql-data"
          }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["SqlSnapshotTarget"] }
          Null                        = { "aws:TagKeys" = "false" }
        }
      },
      {
        # A full retirement deletes the lab's DLM snapshots: the DLM role's scope, pinned to this exact policy.
        Sid      = "RetireManagedSqlSnapshots"
        Effect   = "Allow"
        Action   = "ec2:DeleteSnapshot"
        Resource = "arn:aws:ec2:${var.aws_region}::snapshot/*"
        Condition = {
          StringEquals = {
            "ec2:Owner"                                   = var.aws_account_id
            "aws:ResourceTag/SqlSnapshotPolicy"           = local.sql_snapshot_marker.SqlSnapshotPolicy
            "aws:ResourceTag/Environment"                 = "dev"
            "aws:ResourceTag/aws:dlm:lifecycle-policy-id" = one(aws_dlm_lifecycle_policy.sql_data[*].id)
          }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["route53:GetHostedZone", "route53:ListResourceRecordSets"]
        Resource = "arn:aws:route53:::hostedzone/${local.sql_promotion.zone_id}"
      },
      {
        # Retirement deletes the writer record; commissioning a first writer creates it. A first writer is
        # commissioned without the promotion grant, so its selector, network and record effects live here too.
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = "arn:aws:route53:::hostedzone/${local.sql_promotion.zone_id}"
        Condition = { "ForAllValues:StringEquals" = {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["sql.demo.internal"]
          "route53:ChangeResourceRecordSetsRecordTypes"           = ["A"]
          "route53:ChangeResourceRecordSetsActions"               = ["DELETE", "CREATE"]
        } }
      },
      {
        Effect   = "Allow"
        Action   = "route53:GetChange"
        Resource = "arn:aws:route53:::change/*"
      },
      {
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = local.sql_replacement_volume
        Condition = {
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["SqlSnapshotTarget", "SqlWriterGeneration"] }
          StringEquals = {
            "aws:ResourceTag/Environment"      = "dev", "aws:ResourceTag/Role" = "sql-data", "aws:ResourceTag/Project" = "demo"
            "aws:RequestTag/SqlSnapshotTarget" = "dev-active-sql-data"
          }
          Null = { "aws:RequestTag/SqlWriterGeneration" = "false" }
        }
      },
      {
        Effect   = "Allow"
        Action   = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = "${local.sql_replacement_ec2}:network-interface/*"
        Condition = {
          StringEquals = { "aws:ResourceTag/Project" = "demo", "aws:ResourceTag/Environment" = "dev" }
          ArnEquals    = { "ec2:Vpc" = "${local.sql_replacement_ec2}:vpc/${local.sql_replacement_manifest.deployment.vpc_id}" }
          Null         = { "aws:ResourceTag/SqlRecoveryLaunchToken" = "false" }
        }
      },
      {
        Effect = "Allow"
        Action = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = [for group in [local.sql_replacement_manifest.deployment.management_group_id,
        local.sql_replacement_manifest.deployment.service_group_id] : "${local.sql_replacement_ec2}:security-group/${group}"]
      },
      {
        Effect   = "Allow"
        Action   = "ecs:DescribeServices"
        Resource = local.sql_promotion.services
      },
      {
        Effect    = "Allow"
        Action    = "ecs:ListTasks"
        Resource  = "*"
        Condition = { ArnEquals = { "ecs:cluster" = local.sql_promotion.cluster } }
      },
      {
        Effect   = "Allow"
        Action   = "ecs:DescribeTasks"
        Resource = "${local.sql_promotion_ecs_arn}:task/${basename(local.sql_promotion.cluster)}/*"
      },
    ]
  })

  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy_attachment" "dev_sql_lifecycle" {
  count      = length(aws_iam_policy.dev_sql_lifecycle)
  role       = aws_iam_role.dev_sql_service_recovery[0].name
  policy_arn = aws_iam_policy.dev_sql_lifecycle[0].arn
}

resource "aws_iam_role_policy" "dev_sql_lifecycle_operator" {
  count = local.sql_lifecycle_enabled && local.sql_lifecycle_operator ? 1 : 0
  name  = "demo-dev-sql-lifecycle-requests"
  role  = "TerragruntDemoDevOperator"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["states:StartExecution"]
      Resource = aws_sfn_state_machine.dev_sql_coordinator[0].arn
      }, {
      Effect   = "Allow"
      Action   = ["states:DescribeExecution"]
      Resource = "arn:aws:states:${var.aws_region}:${var.aws_account_id}:execution:${local.sql_coordinator_name}:*"
      }, {
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem"]
      Resource = local.sql_writer_authority_table_arn
      Condition = {
        "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["sql-primary", "sql-lifecycle"] }
        Null                        = { "dynamodb:LeadingKeys" = "false" }
      }
    }]
  })
}
