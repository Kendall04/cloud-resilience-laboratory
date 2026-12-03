locals {
  sql_promotion          = try(local.sql_replacement_manifest.promotion, null)
  sql_promotion_enabled  = local.sql_replacement_enabled ? local.sql_replacement_binding.promotion_enabled : false
  sql_promotion_zone_arn = local.sql_promotion_enabled ? "arn:aws:route53:::hostedzone/${local.sql_promotion.zone_id}" : null
  sql_promotion_ecs_arn  = "arn:aws:ecs:${var.aws_region}:${var.aws_account_id}"
}

resource "aws_iam_policy" "dev_sql_promotion" {
  count = local.sql_promotion_enabled ? 1 : 0
  # Managed: the gateway role's inline policies would exceed IAM's 10,240-character aggregate.
  name = "demo-dev-sql-writer-promotion"

  lifecycle {
    precondition {
      condition = try(
        can(regex("^Z[A-Z0-9]{1,31}$", local.sql_promotion.zone_id)) &&
        can(regex("^${local.sql_promotion_ecs_arn}:cluster/[A-Za-z0-9_-]+$", local.sql_promotion.cluster)) &&
        length(toset(local.sql_promotion.services)) == 2 &&
        alltrue([for service in local.sql_promotion.services :
          can(regex("^${local.sql_promotion_ecs_arn}:service/${basename(local.sql_promotion.cluster)}/[A-Za-z0-9_-]+$", service))
        ]) &&
        can(regex("^sg-[0-9a-f]{17}$", local.sql_promotion.task_security_group)) &&
        var.sql_detector_binding.sql_security_group == local.sql_replacement_manifest.deployment.service_group_id &&
        var.sql_detector_binding.vpc_id == local.sql_replacement_manifest.deployment.vpc_id,
        false
      )
      error_message = "Bind the DEV private zone, both services in the existing cluster, and the shared private SQL and task security groups."
    }
  }

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ObserveExactFencePreconditions"
        Effect    = "Allow"
        Action    = ["ec2:DescribeInstanceStatus", "ec2:DescribeVolumesModifications"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid      = "TerminateScopedDevSqlSource"
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstanceAttribute", "ec2:TerminateInstances"]
        Resource = local.sql_replacement_candidate
        Condition = { StringEquals = {
          "aws:ResourceTag/Project" = "demo", "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql"
        } }
      },
      {
        Sid      = "SetNetworkGroupsOnTaggedCandidateEni"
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
        Sid    = "UseOnlyTheApprovedPrivateSqlGroups"
        Effect = "Allow"
        Action = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = [for group in [local.sql_replacement_manifest.deployment.management_group_id,
        local.sql_replacement_manifest.deployment.service_group_id] : "${local.sql_replacement_ec2}:security-group/${group}"]
      },
      {
        Sid      = "SetOnlyTheActiveDlmSelectorAndGeneration"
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
        Sid      = "ReadBoundPrivateZone"
        Effect   = "Allow"
        Action   = ["route53:GetHostedZone", "route53:ListResourceRecordSets"]
        Resource = local.sql_promotion_zone_arn
      },
      {
        Sid      = "ChangeOnlySqlWriterRecord"
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = local.sql_promotion_zone_arn
        Condition = {
          "ForAllValues:StringEquals" = {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["sql.demo.internal"]
            "route53:ChangeResourceRecordSetsRecordTypes"           = ["A"]
            "route53:ChangeResourceRecordSetsActions"               = ["DELETE", "CREATE"]
          }
        }
      },
      {
        Sid      = "ReadRoute53ChangeProgress"
        Effect   = "Allow"
        Action   = "route53:GetChange"
        Resource = "arn:aws:route53:::change/*"
      },
      {
        Sid      = "ReadBoundRuntimeServices"
        Effect   = "Allow"
        Action   = "ecs:DescribeServices"
        Resource = local.sql_promotion.services
      },
      {
        Sid       = "ListTasksOnlyInBoundCluster"
        Effect    = "Allow"
        Action    = "ecs:ListTasks"
        Resource  = "*"
        Condition = { ArnEquals = { "ecs:cluster" = local.sql_promotion.cluster } }
      },
      {
        Sid      = "ReadTasksInBoundCluster"
        Effect   = "Allow"
        Action   = "ecs:DescribeTasks"
        Resource = "${local.sql_promotion_ecs_arn}:task/${basename(local.sql_promotion.cluster)}/*"
      },
    ]
  })

  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy_attachment" "dev_sql_promotion" {
  count      = length(aws_iam_policy.dev_sql_promotion)
  role       = aws_iam_role.dev_sql_service_recovery[0].name
  policy_arn = aws_iam_policy.dev_sql_promotion[0].arn
}

resource "aws_vpc_security_group_egress_rule" "dev_sql_verify_runtime" {
  count                        = local.sql_promotion_enabled ? 1 : 0
  security_group_id            = aws_security_group.dev_sql_detector[0].id
  referenced_security_group_id = local.sql_promotion.task_security_group
  ip_protocol                  = "tcp"
  from_port                    = 8081
  to_port                      = 8081
  tags                         = local.sql_detector_tags
}

resource "aws_security_group_rule" "dev_sql_verify_runtime" {
  count                    = local.sql_promotion_enabled ? 1 : 0
  security_group_id        = local.sql_promotion.task_security_group
  source_security_group_id = aws_security_group.dev_sql_detector[0].id
  type                     = "ingress"
  protocol                 = "tcp"
  from_port                = 8081
  to_port                  = 8081
}
