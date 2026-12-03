variable "instance_type" {
  description = "EC2 instance type for the SQL server."
  type        = string
  default     = "t3a.small"
}
variable "cpu_credits" {
  description = "CPU credit mode for T family instances: standard | unlimited."
  type        = string
  default     = "standard"
  validation {
    condition     = contains(["standard", "unlimited"], var.cpu_credits)
    error_message = "cpu_credits must be 'standard' or 'unlimited'."
  }
}
variable "volume_size_gb" {
  description = "Root volume size in GiB."
  type        = number
  default     = 30
}
variable "private_subnet_ids" {
  description = "Private subnets approved for coordinator SQL launches."
  type        = list(string)
  validation {
    condition     = length(var.private_subnet_ids) >= 2 && length(distinct(var.private_subnet_ids)) == length(var.private_subnet_ids) && alltrue([for id in var.private_subnet_ids : can(regex("^subnet-[0-9a-f]{8,17}$", id))])
    error_message = "Supply at least two distinct reviewed private subnets."
  }
}

variable "db_instance_sg_id" {
  description = "Service security group attached by the coordinator after successful recovery."
  type        = string
}

variable "sql_management_sg_id" {
  description = "Management-only security group for a candidate, without SQL ingress from ECS."
  type        = string
  validation {
    condition     = can(regex("^sg-[0-9a-f]{8,17}$", var.sql_management_sg_id)) && var.sql_management_sg_id != var.db_instance_sg_id
    error_message = "Set a management security group distinct from the SQL service security group."
  }
}

variable "sql_data_volume_size_gib" {
  description = "Size of a newly initialized SQL data volume. Recovery may require a larger source volume."
  type        = number
  default     = 20
  validation {
    condition     = var.sql_data_volume_size_gib >= 20 && var.sql_data_volume_size_gib <= 16384 && floor(var.sql_data_volume_size_gib) == var.sql_data_volume_size_gib
    error_message = "SQL data volume size must be a whole GiB between 20 and 16384."
  }
}

variable "protected_sql_ami" {
  description = "Approved Ubuntu SQL host image with one root EBS device."
  type        = string
}
