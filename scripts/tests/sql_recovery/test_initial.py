"""First writer of an empty lab: the coordinator drives the real Storage & TLS adapter against AWS doubles."""

import ast
import base64
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock

from test_lifecycle import LifecycleStore
from scripts.sql_recovery.authority import WriterIdentity
from scripts.sql_recovery.initial import InitialWriter, STEPS
from scripts.sql_recovery.lifecycle import Lifecycle
from scripts.sql_recovery.replacement_sources import Sources

QUERY = {"operation": "initializeWriter", "requestId": "first-lab", "deleteDataVolumes": []}
EXECUTION = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:first"
ZONE = "Z0123456789ABCDEFGHIJ"


class FakeRoute53:
    def __init__(self, binding):
        self.binding, self.records, self.changes, self.lose = binding, [], [], False

    def get_hosted_zone(self, Id):
        return {"HostedZone": {"Id": "/hostedzone/" + Id, "Name": "demo.internal.", "Config": {"PrivateZone": True}},
                "VPCs": [{"VPCRegion": self.binding.region, "VPCId": self.binding.vpc_id}]}

    def list_resource_record_sets(self, **kwargs):
        return {"ResourceRecordSets": [dict(record) for record in self.records]}

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        self.changes.append(ChangeBatch)
        for change in ChangeBatch["Changes"]:
            assert change["Action"] == "CREATE" and not any(r["Name"] == change["ResourceRecordSet"]["Name"]
                                                            for r in self.records)
            self.records.append(dict(change["ResourceRecordSet"]))
        if self.lose:
            raise TimeoutError()
        return {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}

    def get_change(self, Id):
        return {"ChangeInfo": {"Id": "/change/" + Id, "Status": "INSYNC"}}


class FirstWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        default = Path(__file__).resolve().parents[3] / "operations" / "sql-backup"
        storage = Path(os.environ.get("SQL_STORAGE_ADAPTER_TEST_ROOT") or default)
        for path in (storage, storage / "storage", storage / "recovery"):
            sys.path.insert(0, str(path))
            cls.addClassCleanup(sys.path.remove, str(path))
        if sys.platform == "win32" and "pwd" not in sys.modules:
            sys.modules["pwd"] = ModuleType("pwd")
            cls.addClassCleanup(sys.modules.pop, "pwd")
        import ebs_snapshots
        import recovery_adapter
        import runtime_steps
        import test_same_az
        import test_s3_backup
        import test_runtime_activation
        cls.b, cls.snapshots, cls.runtime = recovery_adapter, ebs_snapshots, runtime_steps
        cls.same, cls.s3_fixtures, cls.activation = test_same_az, test_s3_backup, test_runtime_activation
        path = storage / "tls" / "issuer.py"
        syntax = ast.parse(path.read_text())
        auth = next(node for node in syntax.body if isinstance(node, ast.FunctionDef) and node.name == "verify_authority")
        namespace = {"require": recovery_adapter.require, "re": re, "SCOPE_FIELDS": {
            "accountId", "region", "instanceId", "imageId", "volumeId", "provisioningId", "operationId",
            "generation", "caDerSha256", "deadlineEpoch", "mode", "renewBeforeDays"},
            "digest": lambda raw: sha256(raw).hexdigest(), "canonical": lambda value: recovery_adapter.canonical(value).encode()}
        exec(compile(ast.Module(body=[auth], type_ignores=[]), str(path), "exec"), namespace)
        cls.verify_issuer_authority = staticmethod(namespace["verify_authority"])

    def setUp(self):
        fixture, s3 = self.same, self.s3_fixtures
        binding = s3.BINDING
        ec2 = s3.BlankVolumeEc2(binding)
        ec2.describe_availability_zones = lambda **kwargs: {"AvailabilityZones": [
            {"ZoneId": "use1-az1", "ZoneName": "us-east-1a", "State": "available"}]}

        self.refuse_tags = False

        def create_tags(Resources, Tags):
            assert Resources == [ec2.data_disk["VolumeId"]]
            if self.refuse_tags:
                raise PermissionError("UnauthorizedOperation")
            current = {tag["Key"]: tag["Value"] for tag in ec2.data_disk["Tags"]}
            current.update({tag["Key"]: tag["Value"] for tag in Tags})
            ec2.data_disk["Tags"] = [{"Key": key, "Value": value} for key, value in current.items()]
            self.tagged.append(Tags)

        def modify_network_interface_attribute(NetworkInterfaceId, Groups):
            host = ec2.candidate[0]
            assert NetworkInterfaceId == host["NetworkInterfaces"][0]["NetworkInterfaceId"]
            host["NetworkInterfaces"][0]["Groups"] = host["SecurityGroups"] = [{"GroupId": group} for group in Groups]
            self.connected.append(Groups)

        ec2.create_tags, ec2.modify_network_interface_attribute = create_tags, modify_network_interface_attribute
        self.tagged, self.connected = [], []
        self.ssm, table, self.s3 = fixture.FakeSsm(), fixture.FakeDynamo(), s3.FakeS3()
        sts = SimpleNamespace(meta=fixture.META, get_caller_identity=lambda: {"Account": fixture.ACCOUNT})
        cloud = fixture.AwsRecovery(ec2, self.ssm, sts, self.s3)
        region = {key: value for key, value in binding.__dict__.items()}
        location = {key: region.pop(key) for key in ("availability_zone", "availability_zone_id", "subnet_id")}
        self.settings = {"deployment": region, "locations": [location], "public_backup_config": s3.CONFIG,
                         "probe_secret": fixture.PROBE, "runtime_secret": self.activation.SECRET,
                         "tls_plan": {"document_name": "demo-dev-sql-tls", "document_version": "3",
                                      "document_sha256": "f" * 64, "issuer_arn":
                                      f"arn:aws:lambda:us-east-1:{fixture.ACCOUNT}:function:demo-dev-sql-tls-issuer:2"}}
        self.time = int(fixture.NOW)
        self.store = LifecycleStore()
        sources = Sources(cloud, self.b, self.snapshots, self.settings, lambda: self.time)
        self.projections, self.issued, self.issue_calls = {}, {}, []

        def issue(arn, event):
            self.issue_calls.append(event)
            ref, command = event["authorizationRef"], event["commandId"]
            projection = self.projections[ref]
            registry = self.store.item
            now = datetime.fromtimestamp(self.time, timezone.utc)
            scope = self.verify_issuer_authority(projection, ref, registry, command, now, fixture.ACCOUNT,
                                                 "us-east-1", self.store.row)
            for changed in (dict(self.store.row, pending=None), dict(self.store.row, provisioningId="other"),
                            None):
                with self.assertRaisesRegex(self.b.Rejected, "TLS_INITIAL_RESERVATION_REQUIRED"):
                    self.verify_issuer_authority(projection, ref, registry, command, now, fixture.ACCOUNT,
                                                 "us-east-1", changed)
            csr = self.csr
            issue_id = self.b.digest([scope["accountId"], scope["region"], scope["instanceId"], scope["generation"],
                                      scope["caDerSha256"], csr])
            self.issued["sql-tls-issue#" + issue_id] = {"bindingSha256": self.b.digest(scope), "csrSha256": csr,
                "certificateDer": "bGVhZg==", "rootDer": "cm9vdA==", "notAfter": "2027-02-24T15:00:00Z"}
            return issue_id

        self.dns = FakeRoute53(binding)
        self.ec2, self.binding, self.table = ec2, binding, table
        self.writer = InitialWriter(self.store, self.b.DynamoReceipts(table, "fixture"), sources, self.settings,
                                    lambda: self.time, tls_transport=SimpleNamespace(issue=issue, receipt=self.issued.get),
                                    persist_tls_authorization=lambda value: self.projections.setdefault(
                                        value["authorizationRef"], value), dns=self.dns, zone=ZONE)
        self.port = Mock()
        self.lifecycle = Lifecycle(self.store, self.port, "a" * 64, lambda: self.time, initial=self.writer)

    def run_lifecycle(self, command):
        return self.lifecycle.run(dict(QUERY), command, enabled=True, execution=EXECUTION)

    def step(self):
        return self.store.row["step"]

    def host_binding(self):
        command = self.ssm.commands[-1]
        return command, json.loads(base64.b64decode(command["Parameters"]["BindingBase64"][0]))

    def complete_host(self, payload, plugin=None, status="Success"):
        command, _ = self.host_binding()
        self.ssm.complete(status, payload, command=command)
        if plugin:
            self.ssm.invocations[command["CommandId"]]["PluginName"] = plugin

    def drive(self, expected_step, host=None, *, rounds=8):
        """START or POLL as the workflow would until the lifecycle leaves this step."""
        command, reply = "START", None
        for _ in range(rounds):
            reply = self.run_lifecycle(command)
            if self.step() != expected_step or reply["status"] in {"BLOCKED", "FAILED", "INITIALIZED"}:
                return reply
            if host and command == "START" and self.ssm.commands and self.ssm.commands[-1]["CommandId"] not in self.ssm.invocations:
                host()
            command = reply.get("nextCommand", "POLL")
        self.fail(f"{expected_step} did not settle: {reply}")

    def prepare(self):
        attempt = None

        def mount():
            _, binding = self.host_binding()
            kind = binding["source"]["kind"]
            action = self.ssm.commands[-1]["Parameters"]["Action"]
            self.complete_host({"status": "VOLUME_MOUNTED" if action == ["prepare-storage"] else "SQL_DATABASE_VERIFIED",
                                "instanceId": self.same.CANDIDATE, "attemptId": binding["attemptId"],
                                "volumeId": binding["volumeId"], "sourceKind": kind})

        first = self.run_lifecycle("START")
        self.assertEqual(("UNKNOWN", "POLL"), (first["status"], first["nextCommand"]))
        attempt = self.store.row["provisioningId"]
        self.assertEqual("prepare_recovery_volume", self.drive("prepare_sql_instance")["step"])

        command = "START"
        for _ in range(12):
            reply = self.run_lifecycle(command)
            if self.step() != "prepare_recovery_volume":
                break
            if self.ec2.data_disk is not None and self.ec2.data_disk["State"] == "creating":
                self.ec2.data_disk["State"] = "available"
            if self.ssm.commands and self.ssm.commands[-1]["CommandId"] not in self.ssm.invocations:
                mount()
            command = reply.get("nextCommand", "POLL")
        self.assertEqual("provision_sql_tls", self.step())
        self.tls()
        self.assertEqual("recover_database", self.step())
        self.assertEqual("apply_sql_schema", self.drive("recover_database", mount)["step"])
        applied = {"status": "SQL_SCHEMA_APPLIED", "instanceId": self.same.CANDIDATE,
                   "volumeId": self.s3_fixtures.DESTINATION, "attemptId": attempt,
                   "schemaSha256": self.runtime.APPROVED_SCHEMA_SHA256, "migrations": self.runtime.MIGRATIONS}
        self.assertEqual("register-writer", self.drive("apply_sql_schema", lambda: self.complete_host(applied))["step"])
        return attempt

    def tls(self):
        self.csr = sha256(b"first-csr").hexdigest()
        command = "START"
        for _ in range(12):
            reply = self.run_lifecycle(command)
            if self.step() != "provision_sql_tls":
                return
            if self.ssm.commands and self.ssm.commands[-1]["CommandId"] not in self.ssm.invocations:
                _, binding = self.host_binding()
                action = self.ssm.commands[-1]["Parameters"]["Action"]
                if action == ["prepare-csr"]:
                    self.complete_host({"bindingSha256": self.b.digest(binding), "status": "CSR_PREPARED",
                                        "csrSha256": self.csr, "csrDer": base64.b64encode(b"first-csr").decode()},
                                       "manageSqlTls")
                else:
                    self.complete_host({"bindingSha256": self.b.digest(binding), "status": "TLS_INSTALLED",
                                        "certificateSha256": sha256(b"leaf").hexdigest()}, "manageSqlTls")
            command = reply.get("nextCommand", "POLL")
        self.fail("TLS did not settle")

    def commission(self, attempt):
        reply = self.run_lifecycle("START")
        self.assertEqual(("IN_PROGRESS", "FIRST_WRITER_REGISTERED"), (reply["status"], reply["code"]))
        writer = self.store.item
        self.assertEqual(("commissioning", 1, attempt), (writer.lifecycle, writer.generation, writer.writer.provisioning_id))
        self.assertEqual("activate_sql_runtime", self.drive("select-backup-volume")["step"])
        self.assertIsNotNone(self.store.item.retention)

        def activate():
            _, binding = self.host_binding()
            self.complete_host(self.activation.activated(binding, activatedAt=self.b.utc(self.time)))

        self.assertEqual("connect-sql-runtime", self.drive("activate_sql_runtime", activate)["step"])
        self.assertEqual("publish-sql-writer", self.drive("connect-sql-runtime")["step"])
        self.assertEqual("start_sql_backups", self.drive("publish-sql-writer")["step"])
        writer = self.store.item
        lineage = self.s3_fixtures.WriterLineage(1, writer.writer.instance_id, attempt, writer.writer.data_volume_id,
                                                 datetime.fromtimestamp(writer.activated_at, timezone.utc))

        def backups():
            key, version = self.s3.publish(datetime.fromtimestamp(self.time + 60, timezone.utc), writer=lineage)
            self.time += 300
            self.complete_host({"status": "BACKUPS_STARTED", "instanceId": writer.writer.instance_id,
                                "volumeId": writer.writer.data_volume_id, "generation": 1, "producer": "ENABLED",
                                "firstRun": "REMOTE_VERIFIED", "manifestKey": key, "manifestVersion": version})

        self.assertEqual("complete", self.drive("start_sql_backups", backups)["step"])
        return self.run_lifecycle("START")

    def test_empty_lab_commissions_one_first_writer_through_the_adapter(self):
        attempt = self.prepare()
        self.port.verify_empty.assert_called_once_with()
        self.assertIsNone(self.store.item)
        projection = next(iter(self.projections.values()))
        self.assertEqual((True, 0, attempt), (projection["initialReservation"], projection["activeGeneration"],
                                              projection["scope"]["provisioningId"]))
        self.assertEqual(1, len(self.issue_calls))
        done = self.commission(attempt)
        self.assertEqual(("INITIALIZED", "FIRST_WRITER_COMMISSIONED"), (done["status"], done["code"]))
        writer = self.store.item
        self.assertEqual((None, 1), (writer.lifecycle, writer.generation))
        self.assertEqual(WriterIdentity(self.same.CANDIDATE, "us-east-1a", attempt, self.same.CANDIDATE_ROOT,
                                        self.s3_fixtures.DESTINATION), writer.writer)
        actions = [call[0] for call in self.ec2.invocations]
        self.assertEqual(["run_instances", "create_volume", "attach_volume"], actions)
        self.assertEqual(1, len(self.connected))
        self.assertEqual([[{"Action": "CREATE", "ResourceRecordSet": self.dns.records[0]}]],
                         [batch["Changes"] for batch in self.dns.changes])
        self.assertEqual("10.0.1.50", self.dns.records[0]["ResourceRecords"][0]["Value"])
        operations = [command["Parameters"]["Action"][0] for command in self.ssm.commands]
        self.assertEqual(["prepare-storage", "prepare-csr", "install-tls", "recover-database", "apply-schema",
                          "activate-runtime", "start-backups"], operations)
        # Every remote effect was a single permit, settled before the next one.
        self.assertIsNone(self.store.row["pending"])
        self.assertEqual(14, self.store.row["sequence"])
        self.assertEqual(("INITIALIZED", "FIRST_WRITER_COMMISSIONED"),
                         (self.run_lifecycle("POLL")["status"], self.run_lifecycle("POLL")["code"]))

    def test_a_second_initialization_or_existing_resources_are_refused(self):
        self.prepare()
        other = dict(QUERY, requestId="another-lab")
        with self.assertRaisesRegex(Exception, "LIFECYCLE_ALREADY_RESERVED"):
            self.lifecycle.run(other, "START", enabled=True, execution=EXECUTION)
        fresh = Lifecycle(LifecycleStore(), self.port, "a" * 64, lambda: self.time, initial=self.writer)
        self.port.verify_empty.side_effect = ValueError("LIFECYCLE_SQL_RESOURCES_STILL_PRESENT")
        with self.assertRaisesRegex(ValueError, "LIFECYCLE_SQL_RESOURCES_STILL_PRESENT"):
            fresh.run(dict(QUERY), "START", enabled=True, execution=EXECUTION)

    def test_lost_launch_acknowledgement_settles_by_readback_without_a_second_instance(self):
        self.ec2.lose_launch = True
        reply = self.run_lifecycle("START")
        self.assertEqual("POLL", reply["nextCommand"])
        self.assertEqual("launch-sql-candidate", self.store.row["pending"]["action"])
        self.ec2.lose_launch = False
        self.assertEqual("prepare_recovery_volume", self.drive("prepare_sql_instance")["step"])
        self.assertEqual(["run_instances"], [call[0] for call in self.ec2.invocations])

    def test_schema_rejection_blocks_and_requires_retirement_instead_of_another_attempt(self):
        attempt = self.prepare_until("apply_sql_schema")

        def rejected():
            self.complete_host({"status": "FAILED", "code": "SCHEMA_TARGET_NOT_EMPTY"}, status="Failed")

        reply = self.drive("apply_sql_schema", rejected)
        self.assertEqual(("BLOCKED", "SCHEMA_TARGET_NOT_EMPTY", True),
                         (reply["status"], reply["code"], reply["requiresRetirement"]))
        self.assertEqual(("initialFailed", attempt), (self.store.row["status"], self.store.row["candidate"]["provisioning_id"]))
        self.assertIsNone(self.store.item)
        # A repeat neither retries the schema nor starts another attempt.
        self.assertEqual("BLOCKED", self.run_lifecycle("START")["status"])
        self.assertEqual(1, len([c for c in self.ssm.commands if c["Parameters"]["Action"] == ["apply-schema"]]))
        with self.assertRaisesRegex(Exception, "LIFECYCLE_ALREADY_RESERVED"):
            self.lifecycle.run(dict(QUERY, requestId="retry-lab"), "START", enabled=True, execution=EXECUTION)

    def test_expired_window_after_launch_records_the_partial_candidate_for_retirement(self):
        self.run_lifecycle("START")
        self.assertEqual("prepare_recovery_volume", self.drive("prepare_sql_instance")["step"])
        self.time = self.store.row["deadline"]
        reply = self.run_lifecycle("START")
        self.assertEqual(("BLOCKED", "INITIALIZATION_WINDOW_EXPIRED"), (reply["status"], reply["code"]))
        candidate = self.store.row["candidate"]
        self.assertEqual((self.same.CANDIDATE, self.same.CANDIDATE_ROOT, None),
                         (candidate["instance_id"], candidate["root_volume_id"], candidate["data_volume_id"]))
        self.assertEqual(["run_instances"], [call[0] for call in self.ec2.invocations])
        retire = {"operation": "retireWriter", "requestId": "remove-attempt", "deleteDataVolumes": []}
        self.port.plan.return_value = [{"action": "terminate"}]
        self.port.observed.return_value = False
        self.port.preflight.return_value = True
        self.assertEqual("RETIREMENT_RESERVED", self.lifecycle.run(retire, "START", enabled=True)["code"])
        self.assertEqual([candidate], self.port.plan.call_args.args[0])

    def test_a_refused_selector_tag_fails_the_attempt_once_its_window_proves_it_never_applied(self):
        # Observed in AWS on 2026-11-30: CreateTags was denied, the intent stayed pending and neither the first writer
        # nor its retirement could move until the tags were applied by hand.
        self.prepare()
        self.assertEqual("FIRST_WRITER_REGISTERED", self.run_lifecycle("START")["code"])
        self.refuse_tags = True
        self.assertEqual("UNKNOWN", self.run_lifecycle("START")["status"])
        self.assertIsNotNone(self.store.row["pending"])
        self.time = self.store.row["deadline"] + 60
        self.assertEqual("UNKNOWN", self.run_lifecycle("POLL")["status"])
        self.assertIsNotNone(self.store.row["pending"])
        self.time = self.store.row["deadline"] + 120
        reply = self.run_lifecycle("POLL")
        self.assertEqual(("BLOCKED", "INITIALIZATION_WINDOW_EXPIRED", True),
                         (reply["status"], reply["code"], reply["requiresRetirement"]))
        row = self.store.row
        self.assertEqual(("initialFailed", None, "not-applied"),
                         (row["status"], row["pending"], row["lastEffect"]["result"]))
        self.assertEqual([], self.tagged)

    def test_a_selector_tag_that_landed_late_still_settles_as_applied(self):
        self.prepare()
        self.run_lifecycle("START")
        self.refuse_tags = True
        self.run_lifecycle("START")
        self.refuse_tags = False
        self.ec2.data_disk["Tags"] += [{"Key": key, "Value": value} for key, value in
                                      self.snapshots.active_volume_tags(1).items()]
        self.time = self.store.row["deadline"] + 300
        self.assertEqual("FIRST_WRITER_STEP_VERIFIED", self.run_lifecycle("POLL")["code"])
        self.assertEqual("applied", self.store.row["lastEffect"]["result"])

    def test_dns_publication_is_create_only_and_settles_a_lost_acknowledgement(self):
        attempt = self.prepare()
        self.run_lifecycle("START")
        self.drive("select-backup-volume")

        def activate():
            _, binding = self.host_binding()
            self.complete_host(self.activation.activated(binding, activatedAt=self.b.utc(self.time)))

        self.drive("activate_sql_runtime", activate)
        self.assertEqual("publish-sql-writer", self.drive("connect-sql-runtime")["step"])
        self.dns.records.append({"Name": "sql.demo.internal.", "Type": "A", "TTL": 60,
                                 "ResourceRecords": [{"Value": "10.0.9.9"}]})
        with self.assertRaisesRegex(Exception, "ACTIVE_SQL_RECORD_CHANGED"):
            self.run_lifecycle("START")
        self.assertEqual([], self.dns.changes)
        self.dns.records.clear()
        self.dns.lose = True
        reply = self.run_lifecycle("START")
        self.assertEqual(("UNKNOWN", "POLL"), (reply["status"], reply["nextCommand"]))
        self.dns.lose = False
        self.assertEqual("start_sql_backups", self.drive("publish-sql-writer")["step"])
        self.assertEqual(1, len(self.dns.changes))
        self.assertEqual(attempt, self.store.item.writer.provisioning_id)

    def prepare_until(self, stop):
        """Run the chain and stop when the lifecycle reaches the given step."""
        drive = self.drive

        def stopping(expected_step, host=None, *, rounds=8):
            if expected_step == stop:
                return {"step": "register-writer"}
            return drive(expected_step, host, rounds=rounds)

        self.drive = stopping
        try:
            attempt = self.prepare()
        finally:
            self.drive = drive
        self.assertEqual(stop, self.step())
        return attempt


if __name__ == "__main__":
    unittest.main()
