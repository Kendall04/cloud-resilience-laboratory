output "sql_storage" {
  description = "SQL launch and storage settings. The coordinator owns runtime instance and volume IDs."
  value = {
    launch_template_id      = aws_launch_template.sql.id
    launch_template_version = aws_launch_template.sql.latest_version
    ami_id                  = aws_launch_template.sql.image_id
    private_subnet_ids      = var.private_subnet_ids
    management_sg_id        = var.sql_management_sg_id
    service_sg_id           = var.db_instance_sg_id
    database                = "demodb"
    data_volume = {
      size_gib              = var.sql_data_volume_size_gib
      type                  = "gp3"
      encrypted             = true
      kms_key_alias         = "alias/aws/ebs"
      delete_on_termination = false
      filesystem            = "xfs"
      mount_path            = "/var/opt/mssql/app-data"
    }
  }
}

output "sql_endpoint" {
  description = "Private SQL endpoint for the coordinator binding. Terraform creates no record in this zone."
  value = {
    hosted_zone_id  = aws_route53_zone.sql.zone_id
    hosted_zone_arn = aws_route53_zone.sql.arn
    zone_name       = aws_route53_zone.sql.name
    vpc_id          = local.sql_vpc_id
    record_name     = "sql.demo.internal"
    record_type     = "A"
  }
}
