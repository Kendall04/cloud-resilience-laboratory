data "aws_ami" "sql" {
  filter {
    name   = "image-id"
    values = [var.protected_sql_ami]
  }
}

resource "aws_launch_template" "sql" {
  name          = "${local.name}-sql"
  image_id      = data.aws_ami.sql.id
  instance_type = var.instance_type

  iam_instance_profile {
    name = split("/", local.expected["dev/sql-profile"])[1]
  }

  credit_specification {
    cpu_credits = var.cpu_credits
  }

  metadata_options {
    http_tokens = "required"
  }

  network_interfaces {
    associate_public_ip_address = false
    device_index                = 0
    security_groups             = [var.sql_management_sg_id]
  }

  block_device_mappings {
    device_name = data.aws_ami.sql.root_device_name
    ebs {
      volume_type           = "gp3"
      volume_size           = var.volume_size_gb
      encrypted             = true
      delete_on_termination = true
    }
  }

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Role = "sql" })
  }

  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tags, { Role = "root-ebs" })
  }

  tags = local.tags
}

data "aws_subnet" "sql" {
  for_each = toset(var.private_subnet_ids)
  id       = each.value
}

locals {
  # The approved SQL subnets must share one VPC; one() fails the plan otherwise.
  sql_vpc_id = one(distinct([for subnet in data.aws_subnet.sql : subnet.vpc_id]))
}

# Stable private SQL endpoint. Terraform owns only the zone and its VPC association; the SQL recovery
# coordinator alone creates and changes the sql.demo.internal A record of the active writer.
resource "aws_route53_zone" "sql" {
  name    = "demo.internal"
  comment = "DEV private SQL endpoint; the SQL recovery coordinator owns the sql.demo.internal A record"

  vpc {
    vpc_id = local.sql_vpc_id
  }

  tags = local.tags
}
