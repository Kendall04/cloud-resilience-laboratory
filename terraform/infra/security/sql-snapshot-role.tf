resource "aws_iam_role" "dev_sql_snapshots" {
  count = var.dev_cicd_installation_only ? 0 : 1
  name  = "demo-dev-sql-snapshots"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "dlm.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:dlm:${var.aws_region}:${var.aws_account_id}:policy/*" }
      }
    }]
  })
  tags = {
    Project     = "demo"
    Environment = "dev"
    ManagedBy   = "terraform"
    Owner       = "kendall"
  }
}

resource "aws_iam_role_policy" "dev_sql_snapshots" {
  count = var.dev_cicd_installation_only ? 0 : 1
  name  = "sql-data-snapshot-lifecycle"
  role  = aws_iam_role.dev_sql_snapshots[count.index].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DiscoverSnapshotResources"
        Effect    = "Allow"
        Action    = ["ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:DescribeSnapshots"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        # DLM picks its targets by the selector tag. The grant checks only the stable identity of an encrypted
        # SQL data volume: a promotion that retires the old selector while a run already targeted that volume
        # must not deny the snapshot, which put the policy in ERROR and stopped every later run (AWS, 2026-11-29).
        Sid      = "SourceIsEncryptedSqlData"
        Effect   = "Allow"
        Action   = "ec2:CreateSnapshot"
        Resource = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:volume/*"
        Condition = {
          StringEquals = {
            "ec2:VolumeType"              = "gp3"
            "aws:ResourceTag/Project"     = "demo"
            "aws:ResourceTag/Environment" = "dev"
            "aws:ResourceTag/Role"        = "sql-data"
          }
          Bool = { "ec2:Encrypted" = "true" }
          Null = { "aws:ResourceTag/SqlWriterGeneration" = "false" }
        }
      },
      {
        Sid      = "CreateOnlyMarkedSnapshots"
        Effect   = "Allow"
        Action   = "ec2:CreateSnapshot"
        Resource = "arn:aws:ec2:${var.aws_region}::snapshot/*"
        Condition = {
          StringEquals = { "aws:RequestTag/SqlSnapshotPolicy" = local.sql_snapshot_marker.SqlSnapshotPolicy }
        }
      },
      {
        Sid      = "TagSnapshotsAtCreation"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = "arn:aws:ec2:${var.aws_region}::snapshot/*"
        Condition = {
          StringEquals = { "ec2:CreateAction" = "CreateSnapshot" }
        }
      },
      {
        Sid      = "ExpireOnlyManagedSqlSnapshots"
        Effect   = "Allow"
        Action   = "ec2:DeleteSnapshot"
        Resource = "arn:aws:ec2:${var.aws_region}::snapshot/*"
        Condition = {
          StringEquals = {
            "ec2:Owner"                         = var.aws_account_id
            "aws:ResourceTag/SqlSnapshotPolicy" = local.sql_snapshot_marker.SqlSnapshotPolicy
            "aws:ResourceTag/Environment"       = "dev"
          }
          Null = { "aws:ResourceTag/aws:dlm:lifecycle-policy-id" = "false" }
        }
      },
    ]
  })
}
