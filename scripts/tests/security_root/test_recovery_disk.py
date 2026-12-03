"""DEV provisions a recipe; recovered data and compute have independent lifetimes."""
import json
from pathlib import Path
import unittest
import model


class RecoveryDiskTests(unittest.TestCase):
    def test_only_root_is_managed_by_the_launch_template(self):
        root = Path(__file__).resolve().parents[3]
        files = model.wiring(json.loads((root/'terraform/infra/security/authority.json').read_text()))
        dev = files['terraform/modules/target/dev/data/ordinary-main.tf']
        prod = files['terraform/modules/target/prod/data/ordinary-main.tf']
        outputs = files['terraform/modules/target/dev/data/ordinary-outputs.tf']
        self.assertIn('resource "aws_launch_template" "sql"', dev)
        self.assertEqual(1, dev.count('block_device_mappings'))
        self.assertIn('device_name = data.aws_ami.sql.root_device_name', dev)
        self.assertIn('delete_on_termination = true', dev)
        self.assertIn('encrypted             = true', dev)
        self.assertNotIn('resource "aws_instance"', dev)
        self.assertNotIn('resource "aws_ebs_volume"', dev)
        self.assertNotIn('user_data', dev)
        self.assertIn('delete_on_termination = false', outputs)
        self.assertIn('kms_key_alias         = "alias/aws/ebs"', outputs)
        self.assertIn('mount_path            = "/var/opt/mssql/app-data"', outputs)
        self.assertIn('resource "aws_instance" "db"', prod)

    def test_data_destroy_preserves_launch_template_until_authority_can_be_removed(self):
        root = Path(__file__).resolve().parents[3]
        files = model.wiring(json.loads((root/'terraform/infra/security/authority.json').read_text()))
        authority = files['terraform/modules/target/dev/data/sql-writer-authority.tf.json']
        table = authority['resource']['aws_dynamodb_table']['sql_writer_authority']
        self.assertEqual(["aws_launch_template.sql"], table["depends_on"])
        self.assertEqual("${!var.sql_runtime_retired}", table["deletion_protection_enabled"])
        self.assertFalse(authority["variable"]["sql_runtime_retired"]["default"])
