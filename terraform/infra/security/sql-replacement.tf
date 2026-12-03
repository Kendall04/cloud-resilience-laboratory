locals {
  sql_replacement_binding   = try(var.sql_service_recovery_binding.replacement, null)
  sql_replacement_installed = local.sql_service_recovery_installed && local.sql_replacement_binding != null
  sql_replacement_enabled   = local.sql_replacement_installed ? local.sql_replacement_binding.enabled : false
  sql_replacement_manifest  = local.sql_replacement_installed ? jsondecode(file(local.sql_replacement_binding.manifest_path)) : null
  sql_replacement_document  = local.sql_replacement_installed ? replace(file(local.sql_replacement_binding.document_path), "\r\n", "\n") : null
  sql_replacement_ec2       = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}"
  sql_replacement_region    = "arn:aws:ec2:${var.aws_region}:"
  sql_replacement_candidate = "${local.sql_replacement_ec2}:instance/*"
  sql_replacement_volume    = "${local.sql_replacement_ec2}:volume/*"
  sql_replacement_snapshot  = "${local.sql_replacement_region}:snapshot/*"
  sql_replacement_tls       = try(local.sql_replacement_manifest.tls_plan, null)
  sql_replacement_s3        = try(local.sql_replacement_manifest.s3_enabled == true, false)
  # The producer config is always bound: a promotion or a first writer reads back its first backup.
  sql_replacement_backup = local.sql_replacement_installed ? jsondecode(local.sql_replacement_manifest.public_backup_config) : null
  sql_replacement_runs   = local.sql_replacement_installed ? "${local.sql_replacement_backup.Prefix}/runs/*" : ""
}

resource "aws_ssm_document" "dev_sql_replacement" {
  count           = local.sql_replacement_installed ? 1 : 0
  name            = "demo-dev-sql-recovery-volume"
  document_type   = "Command"
  document_format = "JSON"
  content         = local.sql_replacement_document
  tags            = local.sql_detector_tags

  lifecycle {
    precondition {
      condition = (
        filesha256(local.sql_replacement_binding.manifest_path) == local.sql_replacement_binding.manifest_sha256 &&
        sha256(local.sql_replacement_document) == "e9a830f996727c21b43ec7809a0df67692b511d97c84a89b19fd558c0e558c58"
      )
      error_message = "The deployment manifest and Storage & TLS command document must match their reviewed hashes."
    }
    precondition {
      condition = (
        local.sql_replacement_manifest.deployment.account_id == var.aws_account_id &&
        local.sql_replacement_manifest.deployment.region == var.aws_region &&
        can(regex("^arn:aws:iam::${var.aws_account_id}:role/[A-Za-z0-9/_+=,.@-]+$", local.sql_replacement_manifest.instance_role_arn)) &&
        can(regex("^arn:aws:kms:${var.aws_region}:${var.aws_account_id}:key/[0-9a-f-]+$", local.sql_replacement_manifest.deployment.data_key_arn)) &&
        local.sql_replacement_manifest.deployment.management_group_id != local.sql_replacement_manifest.deployment.service_group_id &&
        length(local.sql_replacement_manifest.locations) > 0 &&
        local.sql_replacement_manifest.deployment.snapshot_policy_id == one(aws_dlm_lifecycle_policy.sql_data[*].id)
      )
      error_message = "Bind the existing DEV recovery resources, the lab's DLM snapshot policy and management-only security group in this account and region."
    }
    precondition {
      condition = local.sql_replacement_tls == null ? true : (
        can(regex("^arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:demo-dev-sql-tls-issuer:[1-9][0-9]*$", local.sql_replacement_tls.issuer_arn)) &&
        local.sql_replacement_tls.document_name == "demo-dev-sql-tls" &&
        can(regex("^[1-9][0-9]*$", local.sql_replacement_tls.document_version)) &&
        can(regex("^[0-9a-f]{64}$", local.sql_replacement_tls.document_sha256))
      )
      error_message = "Use the existing version-qualified DEV issuer and pinned TLS command document."
    }
    precondition {
      condition = try(local.sql_replacement_manifest.runtime_secret, null) == null ? true : (
        can(regex("^arn:aws:secretsmanager:${var.aws_region}:${var.aws_account_id}:secret:demo/dev/db/sql-app-password-[A-Za-z0-9]{6}$",
        local.sql_replacement_manifest.runtime_secret.secretArn)) &&
        can(regex("^[A-Za-z0-9-]{32,64}$", local.sql_replacement_manifest.runtime_secret.versionId))
      )
      error_message = "Bind the exact runtime password version of demo/dev/db/sql-app-password that the connection secret uses."
    }
    precondition {
      condition = (
        can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", local.sql_replacement_backup.Bucket)) &&
        can(regex("^[a-z0-9][a-z0-9/_-]{1,120}$", local.sql_replacement_backup.Prefix)) &&
        alltrue([for key in [local.sql_replacement_backup.BackupKeyArn, local.sql_replacement_backup.TextKeyArn] :
          can(regex("^arn:aws:kms:${var.aws_region}:${var.aws_account_id}:key/[0-9a-f-]+$", key))
        ]) &&
        sha256(local.sql_replacement_manifest.public_backup_config) == local.sql_replacement_manifest.deployment.config_sha256
      )
      error_message = "Bind the approved versioned SQL backup store, exact public producer config and its regional keys."
    }
  }
}

resource "aws_iam_role_policy" "dev_sql_replacement_read" {
  count = local.sql_replacement_installed ? 1 : 0
  name  = "sql-replacement-evidence"
  role  = aws_iam_role.dev_sql_service_recovery[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadRegionalRecoveryEvidence"
        Effect = "Allow"
        Action = [
          "ec2:DescribeAvailabilityZones", "ec2:DescribeFastSnapshotRestores", "ec2:DescribeImages",
          "ec2:DescribeInstances", "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSecurityGroups",
          "ec2:DescribeSnapshots", "ec2:DescribeSubnets", "ec2:DescribeVolumes", "ec2:DescribeVolumeStatus",
          "ssm:DescribeInstanceInformation", "ssm:ListCommands",
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid      = "ReadOnlyClaimedIncidentJournal"
        Effect   = "Allow"
        Action   = "dynamodb:GetItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-incident#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Sid      = "ReadAndReconcileTechnicalReceipts"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-operation#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
    ]
  })
}

resource "aws_iam_policy" "dev_sql_replacement_mutation" {
  count = local.sql_replacement_enabled ? 1 : 0
  # Managed: the gateway role's inline policies would exceed IAM's 10,240-character aggregate.
  name = "demo-dev-sql-replacement-candidate-effects"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RunFromReviewedDeployment"
        Effect = "Allow"
        Action = "ec2:RunInstances"
        Resource = concat([
          "${local.sql_replacement_region}:image/${local.sql_replacement_manifest.deployment.image_id}",
          "${local.sql_replacement_ec2}:launch-template/${local.sql_replacement_manifest.deployment.template_id}",
          "${local.sql_replacement_ec2}:security-group/${local.sql_replacement_manifest.deployment.management_group_id}",
          "${local.sql_replacement_ec2}:network-interface/*",
          local.sql_replacement_volume,
          ], [for location in local.sql_replacement_manifest.locations :
          "${local.sql_replacement_ec2}:subnet/${location.subnet_id}"
        ])
        Condition = { ArnEquals = {
          "ec2:LaunchTemplate" = "${local.sql_replacement_ec2}:launch-template/${local.sql_replacement_manifest.deployment.template_id}"
        } }
      },
      {
        Sid      = "LaunchOnlyTaggedCandidates"
        Effect   = "Allow"
        Action   = "ec2:RunInstances"
        Resource = local.sql_replacement_candidate
        Condition = {
          ArnEquals = {
            "ec2:LaunchTemplate"  = "${local.sql_replacement_ec2}:launch-template/${local.sql_replacement_manifest.deployment.template_id}"
            "ec2:InstanceProfile" = local.sql_replacement_manifest.deployment.profile_arn
          }
          StringEquals = {
            "aws:RequestTag/Project"     = "demo"
            "aws:RequestTag/Environment" = "dev"
            "aws:RequestTag/Role"        = "sql"
          }
          Null = { "aws:RequestTag/SqlRecoveryLaunchToken" = "false", "aws:RequestTag/SqlProvisioningId" = "false" }
        }
      },
      {
        Sid      = "CreateOnlyEncryptedRecoveryVolumes"
        Effect   = "Allow"
        Action   = "ec2:CreateVolume"
        Resource = local.sql_replacement_volume
        Condition = {
          Bool      = { "ec2:Encrypted" = "true" }
          ArnEquals = { "ec2:KmsKeyId" = local.sql_replacement_manifest.deployment.data_key_arn }
          StringEquals = {
            "ec2:VolumeType"             = "gp3"
            "ec2:AvailabilityZone"       = [for location in local.sql_replacement_manifest.locations : location.availability_zone]
            "aws:RequestTag/Project"     = "demo"
            "aws:RequestTag/Environment" = "dev"
            "aws:RequestTag/Role"        = "sql-data"
          }
          Null = { "ec2:ParentSnapshot" = "false", "aws:RequestTag/SqlRecoveryVolumeToken" = "false" }
        }
      },
      {
        # The first writer of an empty lab: a blank volume, never a snapshot, explicitly marked as initial.
        Sid      = "CreateOnlyBlankFirstWriterVolume"
        Effect   = "Allow"
        Action   = "ec2:CreateVolume"
        Resource = local.sql_replacement_volume
        Condition = {
          Bool      = { "ec2:Encrypted" = "true" }
          ArnEquals = { "ec2:KmsKeyId" = local.sql_replacement_manifest.deployment.data_key_arn }
          StringEquals = {
            "ec2:VolumeType"                  = "gp3"
            "ec2:AvailabilityZone"            = [for location in local.sql_replacement_manifest.locations : location.availability_zone]
            "aws:RequestTag/Project"          = "demo"
            "aws:RequestTag/Environment"      = "dev"
            "aws:RequestTag/Role"             = "sql-data"
            "aws:RequestTag/SqlInitialVolume" = "EMPTY_DATABASE"
          }
          Null = { "ec2:ParentSnapshot" = "true", "aws:RequestTag/SqlRecoveryVolumeToken" = "false" }
        }
      },
      {
        Sid      = "ReadOnlyOwnDlmSnapshotsAsSources"
        Effect   = "Allow"
        Action   = "ec2:CreateVolume"
        Resource = local.sql_replacement_snapshot
        Condition = { StringEquals = {
          "ec2:Owner"                                   = var.aws_account_id
          "aws:ResourceTag/aws:dlm:lifecycle-policy-id" = local.sql_replacement_manifest.deployment.snapshot_policy_id
        } }
      },
      {
        Sid       = "TagNewCandidateResourcesOnly"
        Effect    = "Allow"
        Action    = "ec2:CreateTags"
        Resource  = [local.sql_replacement_candidate, local.sql_replacement_volume, "${local.sql_replacement_ec2}:network-interface/*"]
        Condition = { StringEquals = { "ec2:CreateAction" = ["RunInstances", "CreateVolume"] } }
      },
      {
        Sid      = "AttachOnlyToIsolatedCandidateIdentity"
        Effect   = "Allow"
        Action   = "ec2:AttachVolume"
        Resource = local.sql_replacement_candidate
        Condition = {
          StringEquals = { "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql", "aws:ResourceTag/Project" = "demo" }
          Null         = { "aws:ResourceTag/SqlRecoveryLaunchToken" = "false" }
        }
      },
      {
        Sid      = "AttachOnlyDevSqlDataVolumes"
        Effect   = "Allow"
        Action   = "ec2:AttachVolume"
        Resource = local.sql_replacement_volume
        Condition = { StringEquals = {
          "aws:ResourceTag/Environment" = "dev", "aws:ResourceTag/Role" = "sql-data", "aws:ResourceTag/Project" = "demo"
        } }
      },
      {
        Sid      = "RetireOnlyDevSqlDlmSelector"
        Effect   = "Allow"
        Action   = "ec2:DeleteTags"
        Resource = local.sql_replacement_volume
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Environment"       = "dev"
            "aws:ResourceTag/Role"              = "sql-data"
            "aws:ResourceTag/Project"           = "demo"
            "aws:ResourceTag/SqlSnapshotTarget" = "dev-active-sql-data"
          }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["SqlSnapshotTarget"] }
          Null                        = { "aws:TagKeys" = "false" }
        }
      },
      {
        Sid       = "PassOnlyBakedCandidateRole"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = local.sql_replacement_manifest.instance_role_arn
        Condition = { StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" } }
      },
      {
        Sid      = "InvokeReviewedCandidateDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = aws_ssm_document.dev_sql_replacement[0].arn
      },
      {
        Sid       = "UseSpecificEbsKeyThroughEc2"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncrypt*"]
        Resource  = local.sql_replacement_manifest.deployment.data_key_arn
        Condition = { StringEquals = { "kms:ViaService" = "ec2.${var.aws_region}.amazonaws.com" } }
      },
      {
        Sid       = "GrantSpecificKeyOnlyToAwsResource"
        Effect    = "Allow"
        Action    = "kms:CreateGrant"
        Resource  = local.sql_replacement_manifest.deployment.data_key_arn
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } }
      },
    ]
  })

  tags = local.sql_detector_tags
}

resource "aws_iam_role_policy_attachment" "dev_sql_replacement_mutation" {
  count      = length(aws_iam_policy.dev_sql_replacement_mutation)
  role       = aws_iam_role.dev_sql_service_recovery[0].name
  policy_arn = aws_iam_policy.dev_sql_replacement_mutation[0].arn
}

resource "aws_iam_role_policy" "dev_sql_replacement_backup" {
  # Reading backup versions does not depend on S3 restore: first-backup verification and Backup Health need it.
  count = local.sql_replacement_installed ? 1 : 0
  name  = "sql-replacement-backup-sources"
  role  = aws_iam_role.dev_sql_service_recovery[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ListOnlyBackupRunVersions"
        Effect    = "Allow"
        Action    = "s3:ListBucketVersions"
        Resource  = "arn:aws:s3:::${local.sql_replacement_backup.Bucket}"
        Condition = { StringLike = { "s3:prefix" = local.sql_replacement_runs } }
      },
      {
        Sid      = "ReadOnlyExactBackupObjectVersions"
        Effect   = "Allow"
        Action   = "s3:GetObjectVersion"
        Resource = "arn:aws:s3:::${local.sql_replacement_backup.Bucket}/${local.sql_replacement_runs}"
      },
      {
        Sid      = "DecryptOnlyBackupObjectsThroughS3"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = distinct([local.sql_replacement_backup.BackupKeyArn, local.sql_replacement_backup.TextKeyArn])
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com", "kms:CallerAccount" = var.aws_account_id }
          StringLike = {
            "kms:EncryptionContext:aws:s3:arn" = "arn:aws:s3:::${local.sql_replacement_backup.Bucket}/${local.sql_replacement_runs}"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "dev_sql_replacement_restore" {
  count = local.sql_replacement_enabled && local.sql_replacement_s3 ? 1 : 0
  name  = "sql-replacement-backup-restore"
  role  = aws_iam_role.dev_sql_service_recovery[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CreateOnlyBlankBackupRestoreVolume"
        Effect   = "Allow"
        Action   = "ec2:CreateVolume"
        Resource = local.sql_replacement_volume
        Condition = {
          Bool      = { "ec2:Encrypted" = "true" }
          ArnEquals = { "ec2:KmsKeyId" = local.sql_replacement_manifest.deployment.data_key_arn }
          StringEquals = {
            "ec2:VolumeType"             = "gp3"
            "ec2:AvailabilityZone"       = [for location in local.sql_replacement_manifest.locations : location.availability_zone]
            "aws:RequestTag/Project"     = "demo"
            "aws:RequestTag/Environment" = "dev"
            "aws:RequestTag/Role"        = "sql-data"
          }
          Null = {
            "ec2:ParentSnapshot"                    = "true"
            "aws:RequestTag/SqlRecoveryBackupRun"   = "false"
            "aws:RequestTag/SqlRecoveryVolumeToken" = "false"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "dev_sql_replacement_tls" {
  count = local.sql_replacement_enabled && local.sql_replacement_tls != null ? 1 : 0
  name  = "sql-replacement-candidate-tls"
  role  = aws_iam_role.dev_sql_service_recovery[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "RunOnlyConfiguredTlsDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:document/${local.sql_replacement_tls.document_name}"
      },
      {
        Sid      = "InvokeOnlyQualifiedTlsIssuer"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = local.sql_replacement_tls.issuer_arn
      },
      {
        Sid      = "StoreConditionalTlsAuthorizations"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-tls-auth#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Sid      = "ReadSettledIssuanceReceipts"
        Effect   = "Allow"
        Action   = "dynamodb:GetItem"
        Resource = local.sql_writer_authority_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["sql-tls-issue#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
    ]
  })
}
