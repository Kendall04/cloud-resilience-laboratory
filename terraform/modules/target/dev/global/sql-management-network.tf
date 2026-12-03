resource "aws_security_group" "sql_management" {
  name                   = "${local.name}-sql-management-sg"
  description            = "Isolated SQL hosts. Egress to management and storage HTTPS endpoints."
  vpc_id                 = module.vpc.vpc_id
  revoke_rules_on_delete = true
  tags                   = merge(local.tags, { Name = "${local.name}-sql-management-sg" })
}

resource "aws_security_group_rule" "sql_management_https" {
  type              = "egress"
  security_group_id = aws_security_group.sql_management.id
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["0.0.0.0/0"]
  description       = "AWS service HTTPS via private routing"
}

output "sql_management_sg_id" {
  description = "Management-only security group for SQL candidates."
  value       = aws_security_group.sql_management.id
}
