"""Offline writer authority and joint tests against the in-repository Storage & TLS adapter."""

import ast
import base64
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock

from test_authority_contract import MemoryStore, SOURCE
from scripts.sql_recovery.authority import (
    AuthorityConflict, AuthorityToken, EffectIntent, ReplacementHold, ReplacementTarget, SqlWriterAuthority,
)
from scripts.sql_recovery.replacement import OPERATIONS, ReplacementCoordinator
from scripts.sql_recovery.replacement_sources import Sources, choose_source
from scripts.sql_recovery.service import RecoveryRequest


class ReplacementAuthorityTests(unittest.TestCase):
    def test_reserved_replacement_survives_expiry_and_excludes_other_dispatchers(self):
        clock = [10]
        authority = SqlWriterAuthority(MemoryStore(), clock=lambda: clock[0])
        state = authority.register_initial(SOURCE)
        token = AuthorityToken("first", 1)
        hold = ReplacementHold("incident", "deterministic", "1" * 64, "{}")
        authority.reserve_replacement(state, token, hold, 20)
        with self.assertRaises(AuthorityConflict):
            authority.reserve_replacement(state, AuthorityToken("concurrent", 1), hold, 20)
        target = ReplacementTarget("sql-operation#" + "a" * 64, "b" * 64, hold.attempt_id, "use1-az1",
                                   {"sourceInstanceId": SOURCE.instance_id, "launchClientToken": "c" * 64})
        intent = EffectIntent(1, "launch-sql-candidate", target, 1, "d" * 64)
        authority.begin_effect(token, intent)
        clock[0] = 21
        for competing in (lambda: authority.acquire("second", 1, 10, writer=SOURCE, generation=1),
                          lambda: authority.begin_effect(token, intent),
                          lambda: authority.release(token),
                          lambda: authority.abandon_unlaunched_replacement(token, hold)):
            with self.assertRaises(AuthorityConflict):
                competing()
        self.assertEqual(intent, authority.state().pending)

    def test_source_selection_compares_only_eligible_points_and_their_recovery_time(self):
        older_snapshot = {"kind": "EBS_SNAPSHOT", "recovery_at": 1}
        newer_backup = {"kind": "S3_BACKUP", "recovery_at": 2}
        original = {"kind": "ORIGINAL_VOLUME", "recovery_at": 0}
        self.assertIsNone(choose_source([]))
        self.assertEqual(newer_backup, choose_source([older_snapshot, newer_backup]))
        self.assertEqual(older_snapshot, choose_source([older_snapshot]))
        self.assertEqual(original, choose_source([older_snapshot, newer_backup, original]))


class JointReplacementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The adapter lives in this repository; an override can point at another reviewed export.
        default = Path(__file__).resolve().parents[3] / "operations" / "sql-backup"
        storage = Path(os.environ.get("SQL_STORAGE_ADAPTER_TEST_ROOT") or default)
        for path in (storage, storage / "storage", storage / "recovery"):
            sys.path.insert(0, str(path))
            cls.addClassCleanup(sys.path.remove, str(path))
        if sys.platform == "win32" and "pwd" not in sys.modules:
            # The package builder imports pwd, but its host-only methods aren't invoked here.
            sys.modules["pwd"] = ModuleType("pwd")
            cls.addClassCleanup(sys.modules.pop, "pwd")
        import ebs_snapshots
        import recovery_adapter
        import test_cross_az
        import test_same_az
        import test_s3_backup
        cls.same, cls.cross, cls.b, cls.snapshots = test_same_az, test_cross_az, recovery_adapter, ebs_snapshots
        cls.s3_fixtures = test_s3_backup
        # The issuer's authority check only needs the wire data and hashing primitives.
        # Load that exact function without the separate issuer's X.509 dependencies.
        path = storage / "tls" / "issuer.py"
        syntax = ast.parse(path.read_text())
        auth = next(node for node in syntax.body if isinstance(node, ast.FunctionDef) and node.name == "verify_authority")
        namespace = {"require": recovery_adapter.require, "re": re, "SCOPE_FIELDS": {
            "accountId", "region", "instanceId", "imageId", "volumeId", "provisioningId", "operationId",
            "generation", "caDerSha256", "deadlineEpoch", "mode", "renewBeforeDays"},
            "digest": lambda raw: sha256(raw).hexdigest(), "canonical": lambda value: recovery_adapter.canonical(value).encode()}
        exec(compile(ast.Module(body=[auth], type_ignores=[]), str(path), "exec"), namespace)
        cls.verify_issuer_authority = staticmethod(namespace["verify_authority"])

    def test_storage_adapter_builds_the_first_writer_only_from_generation_zero(self):
        request = {**self.same.request("recover_database"), "mode": "INITIALIZE",
                   "activeGeneration": 0, "candidateGeneration": 1,
                   "operation": "provision_sql_tls",
                   "input": {"instanceId": self.same.CANDIDATE, "volumeId": self.same.DATA}}
        self.b.validate_request(request)
        self.assertEqual({"prepare_sql_instance", "prepare_recovery_volume", "recover_database",
                          "provision_sql_tls", "renew_sql_tls", "start_sql_backups",
                          "apply_sql_schema", "activate_sql_runtime", "pause_sql_backups", "resume_sql_backups"},
                         set(self.b.OPERATIONS))
        self.assertEqual(("prepare_sql_instance", "prepare_recovery_volume", "provision_sql_tls",
                          "recover_database", "apply_sql_schema"), self.b.MODES["INITIALIZE"])
        for generations in ((1, 2), (0, 2), (1, 1)):
            with self.assertRaisesRegex(self.b.Rejected, "INVALID_START_SCOPE"):
                self.b.validate_request({**request, "activeGeneration": generations[0],
                                         "candidateGeneration": generations[1]})
        for operation in ("renew_sql_tls", "start_sql_backups", "activate_sql_runtime"):
            with self.assertRaisesRegex(self.b.Rejected, "INVALID_START_SCOPE"):
                self.b.validate_request({**request, "operation": operation})

    def test_storage_renewal_and_producer_control_act_only_on_the_current_generation(self):
        request = {**self.same.request("recover_database"), "mode": "MAINTENANCE",
                   "activeGeneration": 3, "candidateGeneration": 3, "operation": "renew_sql_tls",
                   "input": {"instanceId": self.same.ORIGINAL.instance_id, "volumeId": self.same.ORIGINAL.data_volume_id}}
        self.b.validate_request(request)
        with self.assertRaisesRegex(self.b.Rejected, "INVALID_START_SCOPE"):
            self.b.validate_request({**request, "candidateGeneration": 4})
        # Pausing and resuming the producer exist only as MAINTENANCE on the confirmed writer.
        for operation in ("pause_sql_backups", "resume_sql_backups"):
            self.assertIn(operation, self.b.MODES["MAINTENANCE"])
            self.assertNotIn(operation, self.b.MODES["INITIALIZE"] + self.b.MODES["RECOVER"])

    def test_storage_tls_rollback_readback_is_reported_as_a_failed_renewal(self):
        from tls_steps import scope_for, step

        fixture = self.same
        origin = fixture.ORIGINAL
        request = {**fixture.request("recover_database"), "mode": "MAINTENANCE", "operation": "renew_sql_tls",
                   "activeGeneration": origin.generation, "candidateGeneration": origin.generation,
                   "input": {"instanceId": origin.instance_id, "volumeId": origin.data_volume_id}}
        admission = SimpleNamespace(origin=origin, deployment=fixture.DEPLOYMENT,
                                    tls_plan=SimpleNamespace(renew_before_days=30))
        scope = scope_for(request, admission, origin.provisioning_id)
        adapter = Mock()
        adapter.cloud.command_invocation.return_value = {"CommandId": "install-command",
            "StandardOutputContent": json.dumps({"bindingSha256": self.b.digest(scope),
                "status": "TLS_ROLLED_BACK", "certificateSha256": "a" * 64, "activeCertificateSha256": "b" * 64})}
        row = {"request": request, "dispatches": {"install-sql-certificate": {}},
               "observations": {"prepare-sql-csr": {"result": {"csrSha256": "c" * 64}},
                                "issue-sql-certificate": {"result": {"certificateSha256": "a" * 64,
                                    "notAfter": "2027-02-24T15:00:00Z"}}}}
        step(adapter, row, admission, write=False)
        self.assertEqual("TLS_ROLLED_BACK", adapter.finish.call_args.args[2])
        self.assertEqual("FAILED", adapter.finish.call_args.kwargs["status"])
        adapter.dispatch.assert_not_called()

    def configure(self, *, cross=False, tls=True, backup=False):
        fixture = self.same
        binding = self.cross.CROSS if cross else fixture.DEPLOYMENT
        ec2 = self.cross.SnapshotEc2() if cross else fixture.FakeEc2()
        s3, public_config = None, fixture.CONFIG
        if backup:
            binding = replace(self.s3_fixtures.OTHER_AZ, snapshot_policy_id=self.cross.POLICY_ID)
            snapshot = ec2.snapshot
            ec2 = self.s3_fixtures.BlankVolumeEc2(binding)
            ec2.snapshot = snapshot
            s3, public_config = self.s3_fixtures.FakeS3(), self.s3_fixtures.CONFIG
            s3.publish(self.s3_fixtures.STARTED + timedelta(minutes=15), run="a" * 32)
        functions = ec2.describe_instances
        source_mode = ["missing" if cross else "running"]

        def describe_instances(**kwargs):
            if kwargs["InstanceIds"] != [fixture.SOURCE]:
                return functions(**kwargs)
            mode = source_mode[0]
            if mode == "missing":
                return {"Reservations": []}
            instance = {"InstanceId": fixture.SOURCE, "VpcId": binding.vpc_id, "State": {"Name": mode},
                        "Placement": {"AvailabilityZone": "us-east-1a"}, "RootDeviceName": "/dev/sda1",
                        "Tags": fixture.tag_list(SqlProvisioningId=fixture.ORIGINAL.provisioning_id),
                        "BlockDeviceMappings": []}
            if mode in {"shutting-down", "terminated"}:
                del instance["VpcId"]  # As EC2 reports an instance shutting down or terminated.
            else:
                instance["BlockDeviceMappings"] = [
                    {"DeviceName": "/dev/sda1", "Ebs": {"VolumeId": fixture.SOURCE_ROOT}},
                    {"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": fixture.DATA, "DeleteOnTermination": False}},
                ]
            return {"Reservations": [{"OwnerId": fixture.ACCOUNT, "Instances": [instance]}]}

        ec2.describe_instances = describe_instances
        ec2.describe_availability_zones = lambda **kwargs: {"AvailabilityZones": [
            {"ZoneId": args[0], "ZoneName": args[1], "State": "available"}
            for args in (("use1-az1", "us-east-1a"), ("use1-az2", "us-east-1b"))
            if args[0] in kwargs.get("ZoneIds", []) or args[1] in kwargs.get("ZoneNames", [])]}
        ec2.get_paginator = lambda name: SimpleNamespace(
            paginate=lambda **kwargs: [{"Snapshots": [ec2.snapshot] if ec2.snapshot else []}])
        ssm, table = fixture.FakeSsm(), fixture.FakeDynamo()
        sts = SimpleNamespace(meta=fixture.META, get_caller_identity=lambda: {"Account": fixture.ACCOUNT})
        cloud = fixture.AwsRecovery(ec2, ssm, sts, s3)
        region = asdict(binding)
        location = {key: region.pop(key) for key in ("availability_zone", "availability_zone_id", "subnet_id")}
        settings = {"deployment": region, "locations": [location], "public_backup_config": public_config,
                    "probe_secret": fixture.PROBE, "s3_enabled": backup,
                    "tls_plan": {"document_name": "demo-dev-sql-tls", "document_version": "3",
                                 "document_sha256": "f" * 64,
                                 "issuer_arn": f"arn:aws:lambda:us-east-1:{fixture.ACCOUNT}:function:demo-dev-sql-tls-issuer:2"}}
        self.time = int(fixture.NOW) - 10800
        store = MemoryStore()
        sources = Sources(cloud, self.b, self.snapshots, settings, lambda: self.time)
        projections, issued, issue_calls = {}, {}, []
        self.lose_issuance = False

        def issue(arn, event):
            issue_calls.append(event)
            ref, command = event["authorizationRef"], event["commandId"]
            projection = projections[ref]
            wire = asdict(coordinator.authority.state())
            scope = self.verify_issuer_authority(projection, ref, wire, command,
                                                 datetime.fromtimestamp(self.time, timezone.utc),
                                                 fixture.ACCOUNT, "us-east-1")
            with self.assertRaises(self.b.Rejected):
                self.verify_issuer_authority(dict(projection, leaseEpoch=projection["leaseEpoch"] - 1),
                                             ref, wire, command, datetime.fromtimestamp(self.time, timezone.utc),
                                             fixture.ACCOUNT, "us-east-1")
            csr = self.csr_fingerprint
            issue_id = self.b.digest([scope["accountId"], scope["region"], scope["instanceId"],
                                      scope["generation"], scope["caDerSha256"], csr])
            issued["sql-tls-issue#" + issue_id] = {"bindingSha256": self.b.digest(scope), "csrSha256": csr,
                "certificateDer": "bGVhZg==", "rootDer": "cm9vdA==", "notAfter": "2027-02-24T15:00:00Z"}
            if self.lose_issuance:
                raise self.b.Unavailable("TLS_ISSUER_RESPONSE_LOST")
            return issue_id

        coordinator = ReplacementCoordinator(
            store, self.b.DynamoReceipts(table, "fixture"), sources, "a" * 64, lambda: self.time,
            verify_incident=lambda scope: scope.execution_id == "execution:incident",
            tls_transport=SimpleNamespace(issue=issue, receipt=issued.get) if tls else None,
            persist_tls_authorization=lambda value: projections.setdefault(value["authorizationRef"], value))
        writer = replace(SOURCE, instance_id=fixture.SOURCE, root_volume_id=fixture.SOURCE_ROOT,
                         data_volume_id=fixture.DATA, provisioning_id=fixture.ORIGINAL.provisioning_id)
        state = coordinator.authority.register_initial(writer)
        if cross:
            # The writer's earlier in-service retention witness survives loss of the source AZ.
            from scripts.sql_recovery.authority import RetentionWitness
            witness = RetentionWitness(binding.account_id, binding.region, binding.vpc_id, 4, writer, "use1-az1",
                                       fixture.CREATED, "", binding.data_key_arn, int(fixture.NOW) - 120)
        else:
            ec2.data_disk["Tags"] = fixture.tag_list(Project="demo", Environment="dev", Role="sql-data",
                                                    SqlWriterGeneration="4")
            ec2.data_disk.update(State="in-use", Attachments=[
                {"InstanceId": fixture.SOURCE, "State": "attached", "DeleteOnTermination": False}])
            witness = sources.retention(replace(state, generation=4))
            source_mode[0] = "terminated"
            ec2.data_disk.update(State="available", Attachments=[])
        store.item = replace(state, generation=4, authority_version=7, retention=witness)
        self.time = int(fixture.NOW)
        self.coordinator, self.ec2, self.ssm, self.source_mode = coordinator, ec2, ssm, source_mode
        self.s3, self.issue_calls = s3, issue_calls
        self.scope = RecoveryRequest("a" * 64, "execution:incident", writer, 4, 7, self.time,
                                     self.time + 89, "investigateAvailabilityZone" if cross else "evaluateReplacement")

    def run_operation(self, operation, command):
        return self.coordinator.invoke(self.scope, OPERATIONS[operation], command, enabled=True)

    def complete_ssm(self, status="Success"):
        command = self.ssm.commands[-1]
        host = json.loads(base64.b64decode(command["Parameters"]["BindingBase64"][0]))
        self.ssm.complete(status, {
            "status": "VOLUME_MOUNTED" if command["Parameters"]["Action"] == ["prepare-storage"] else
            "SQL_DATABASE_VERIFIED", "instanceId": self.same.CANDIDATE, "attemptId": host["attemptId"],
            "volumeId": host["volumeId"], "sourceKind": host["source"]["kind"],
        })

    def complete_tls(self, *, lost_issuance=False):
        def host_result(**payload):
            command = self.ssm.commands[-1]
            binding = json.loads(base64.b64decode(command["Parameters"]["BindingBase64"][0]))
            self.ssm.complete("Success", {"bindingSha256": self.b.digest(binding), **payload})
            self.ssm.invocations[command["CommandId"]]["PluginName"] = "manageSqlTls"

        self.assertEqual("POLL", self.run_operation(2, "START")["nextCommand"])
        csr = b"test-csr"
        self.csr_fingerprint = sha256(csr).hexdigest()
        host_result(status="CSR_PREPARED", csrSha256=self.csr_fingerprint, csrDer=base64.b64encode(csr).decode())
        self.assertEqual("TLS_CSR_VERIFIED", self.run_operation(2, "POLL")["code"])
        self.lose_issuance = lost_issuance
        self.assertEqual("POLL", self.run_operation(2, "START")["nextCommand"])
        self.assertEqual("TLS_CERTIFICATE_ISSUED", self.run_operation(2, "POLL")["code"])
        self.assertEqual("POLL", self.run_operation(2, "START")["nextCommand"])
        host_result(status="TLS_INSTALLED", certificateSha256=sha256(b"leaf").hexdigest())
        self.assertEqual("SUCCEEDED", self.run_operation(2, "POLL")["status"])
        self.assertEqual(1, len(self.issue_calls))

    def mount_original(self):
        self.assertEqual("START", self.run_operation(1, "POLL")["nextCommand"])
        self.assertEqual("POLL", self.run_operation(1, "START")["nextCommand"])
        self.assertEqual("START", self.run_operation(1, "POLL")["nextCommand"])
        self.assertEqual("POLL", self.run_operation(1, "START")["nextCommand"])
        self.complete_ssm()
        self.assertEqual("SUCCEEDED", self.run_operation(1, "POLL")["status"])

    def test_same_az_recovers_after_lost_launch_response_and_persists_fenced_candidate(self):
        self.configure()
        self.assertEqual("ORIGINAL_VOLUME", self.coordinator.open(self.scope)["source"])
        state, hold, plan = self.coordinator.owned(self.scope)
        first = self.coordinator.start_request(self.scope, hold, plan, OPERATIONS[0])
        self.assertEqual("READY", self.coordinator.open(self.scope)["status"])
        self.ec2.lose_launch = True
        self.assertEqual("POLL", self.run_operation(0, "START")["nextCommand"])
        self.assertEqual(hold.attempt_id, self.coordinator.authority.state().pending.target.provisioning_id)
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.assertEqual(hold.attempt_id, self.ec2.candidate[0]["Tags"][4]["Value"])
        self.assertEqual(first, self.coordinator.start_request(self.scope, hold, plan, OPERATIONS[0]))
        self.mount_original()
        self.complete_tls(lost_issuance=True)
        self.ssm.lose = True
        self.assertEqual("POLL", self.run_operation(3, "START")["nextCommand"])
        self.complete_ssm()
        result = self.run_operation(3, "POLL")
        self.assertEqual("CANDIDATE_READY", result["status"])
        self.assertEqual(self.same.DATA, result["continuation"]["candidate"]["data_volume_id"])
        self.assertEqual(self.same.SOURCE, result["continuation"]["fence"]["source_instance_id"])
        self.assertEqual(result["continuation"], self.run_operation(3, "POLL")["continuation"])
        self.assertEqual(["run_instances", "attach_volume"], [event[0] for event in self.ec2.invocations])
        self.assertEqual(4, len(self.ssm.arguments))
        self.assertEqual(self.same.SOURCE, self.coordinator.authority.state().writer.instance_id)

    def test_cross_az_lost_volume_create_preserves_isolation_without_source_fence(self):
        self.configure(cross=True)
        self.assertEqual("EBS_SNAPSHOT", self.coordinator.open(self.scope)["source"])
        self.run_operation(0, "START")
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.ec2.lose_create = True
        self.assertEqual("UNKNOWN", self.run_operation(1, "START")["status"])
        self.assertEqual("POLL", self.run_operation(1, "START")["nextCommand"])
        self.ec2.data_disk["State"] = "available"
        self.assertEqual("SNAPSHOT_VOLUME_VERIFIED", self.run_operation(1, "POLL")["code"])
        self.run_operation(1, "START")
        self.assertEqual("SNAPSHOT_ATTACHMENT_VERIFIED", self.run_operation(1, "POLL")["code"])
        self.run_operation(1, "START")
        self.complete_ssm()
        self.assertEqual("SUCCEEDED", self.run_operation(1, "POLL")["status"])
        self.complete_tls()
        self.run_operation(3, "START")
        self.complete_ssm()
        result = self.run_operation(3, "POLL")
        self.assertEqual("CANDIDATE_READY", result["status"])
        self.assertIsNone(result["continuation"]["fence"])
        self.assertEqual("SOURCE_FENCE_UNVERIFIED", result["continuation"]["promotionBlocked"])
        self.assertEqual(["run_instances", "create_volume", "attach_volume"],
                         [event[0] for event in self.ec2.invocations])

    def test_fencing_identity_and_source_points_fail_closed(self):
        self.configure()
        self.source_mode[0] = "stopped"
        with self.assertRaisesRegex(ValueError, "SOURCE_REPLACEMENT_DIAGNOSIS_CHANGED"):
            self.coordinator.open(self.scope)
        self.assertIsNone(self.coordinator.authority.state().replacement)
        self.source_mode[0] = "terminated"
        self.ec2.data_disk["Tags"] += self.same.tag_list(SqlSnapshotTarget="unexpected-selector")
        self.assertEqual("NO_ADMISSIBLE_RECOVERY_POINT", self.coordinator.open(self.scope)["code"])
        self.configure(cross=True)
        self.ec2.snapshot["State"] = "pending"
        self.assertEqual("NO_ADMISSIBLE_RECOVERY_POINT", self.coordinator.open(self.scope)["code"])

    def test_a_host_shutting_down_keeps_its_identity_without_a_vpc(self):
        # Observed in AWS on 2026-11-29: a discarded candidate polled while shutting down had no VpcId.
        self.configure()
        state = self.coordinator.authority.state()
        binding = self.coordinator.sources.locations()[0]
        for mode in ("shutting-down", "terminated"):
            self.source_mode[0] = mode
            host = self.coordinator.sources.source_host(binding, state.writer)
            self.assertEqual((mode, None), (host["State"]["Name"], host.get("VpcId")))

    def test_a_recovery_point_plan_pins_the_observed_termination_for_its_fence(self):
        # Promotion re-derives the source fence at later steps. A snapshot or S3 plan must carry the termination it
        # observed; otherwise each derivation reads a new time and the fence never matches (PROMOTION_FENCE_CHANGED).
        self.configure(cross=True, backup=True)
        self.source_mode[0] = "terminated"
        state = self.coordinator.authority.state()
        plan = self.coordinator.sources.plan(state, True)
        self.assertIn(plan["kind"], {"S3_BACKUP", "EBS_SNAPSHOT"})
        self.assertEqual(self.time, plan["terminal_at"])
        scope = SimpleNamespace(incident_id="a" * 64, token=SimpleNamespace(version=7))
        hold = SimpleNamespace(attempt_id="b" * 64)
        binding = self.b.Deployment(**plan["deployment"])
        candidate = {"instanceId": self.same.CANDIDATE}
        first = self.coordinator.fence(scope, state, hold, plan, binding, candidate)
        self.time += 300
        self.assertEqual(first, self.coordinator.fence(scope, state, hold, plan, binding, candidate))
        # An hour later EC2 no longer lists the terminated source; the recorded termination still fences it
        # (found by the independent review: activation then failed with PROMOTION_FENCE_CHANGED).
        self.source_mode[0] = "missing"
        self.time += 3600
        self.assertEqual(first, self.coordinator.fence(scope, state, hold, plan, binding, candidate))
        # Without a recorded termination, missing EC2 visibility still never fences.
        unrecorded = {key: value for key, value in plan.items() if key != "terminal_at"}
        self.assertIsNone(self.coordinator.fence(scope, state, hold, unrecorded, binding, candidate))

    def test_lost_authority_and_unconfirmed_cas_never_dispatch(self):
        self.configure()
        self.coordinator.open(self.scope)
        old = self.scope
        self.scope = replace(old, execution_id="execution:duplicate")
        with self.assertRaisesRegex(ValueError, "REPLACEMENT_AUTHORITY_CHANGED"):
            self.run_operation(0, "START")
        self.scope = old
        self.coordinator.store.lose_ack = True
        self.assertEqual("UNKNOWN", self.run_operation(0, "START")["status"])
        self.assertEqual([], self.ec2.invocations)
        self.time += 1501
        self.assertEqual("REPLACEMENT_READBACK_DEADLINE", self.run_operation(0, "POLL")["code"])
        self.assertIsNotNone(self.coordinator.authority.state().pending)

    def test_lost_dlm_retirement_is_reconciled_before_same_az_attach(self):
        self.configure()
        self.ec2.data_disk["Tags"] += self.same.tag_list(SqlSnapshotTarget="dev-active-sql-data")
        deleted = []

        def delete_tags(**kwargs):
            deleted.append(kwargs)
            self.ec2.data_disk["Tags"] = [tag for tag in self.ec2.data_disk["Tags"] if
                                         tag["Key"] != "SqlSnapshotTarget"]
            raise TimeoutError()

        self.ec2.delete_tags = delete_tags
        self.coordinator.open(self.scope)
        self.run_operation(0, "START")
        self.run_operation(0, "POLL")
        self.assertEqual("POLL", self.run_operation(1, "START")["nextCommand"])
        self.assertEqual("retire-dlm-source-selector", self.coordinator.authority.state().pending.action)
        self.assertEqual(["run_instances"], [event[0] for event in self.ec2.invocations])
        self.assertEqual("START", self.run_operation(1, "POLL")["nextCommand"])
        self.assertIsNone(self.coordinator.authority.state().pending)
        self.assertEqual([{"Resources": [self.same.DATA], "Tags": [
            {"Key": "SqlSnapshotTarget", "Value": "dev-active-sql-data"}]}], deleted)
        self.mount_original()
        self.assertEqual(1, len(deleted))

    def test_missing_tls_leaves_candidate_mount_receipt_and_reservation(self):
        self.configure(tls=False)
        self.coordinator.open(self.scope)
        self.run_operation(0, "START")
        self.run_operation(0, "POLL")
        self.mount_original()
        result = self.run_operation(2, "START")
        self.assertEqual("CANDIDATE_AWAITING_TLS", result["code"])
        self.assertIsNone(self.coordinator.authority.state().replacement.continuation)
        self.assertEqual(1, len(self.ssm.arguments))

    def test_s3_newer_than_snapshot_restores_exact_versions_on_isolated_candidate(self):
        self.configure(cross=True, backup=True)
        self.assertEqual("S3_BACKUP", self.coordinator.open(self.scope)["source"])
        self.run_operation(0, "START")
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.run_operation(1, "START")
        self.ec2.data_disk["State"] = "available"
        self.assertEqual("BACKUP_VOLUME_VERIFIED", self.run_operation(1, "POLL")["code"])
        self.assertNotIn("SnapshotId", self.ec2.invocations[-1][1])
        self.run_operation(1, "START")
        self.assertEqual("BACKUP_ATTACHMENT_VERIFIED", self.run_operation(1, "POLL")["code"])
        self.run_operation(1, "START")
        self.complete_ssm()
        self.assertEqual("SUCCEEDED", self.run_operation(1, "POLL")["status"])
        self.complete_tls()
        self.run_operation(3, "START")
        self.complete_ssm()
        result = self.run_operation(3, "POLL")
        self.assertEqual("CANDIDATE_READY", result["status"])
        self.assertEqual("backup-aaaaaaaa", result["continuation"]["sourcePoint"]["backup_version"])
        self.assertEqual("SOURCE_FENCE_UNVERIFIED", result["continuation"]["promotionBlocked"])

    def test_source_permission_error_does_not_silently_prefer_a_snapshot(self):
        self.configure(cross=True, backup=True)
        self.s3.errors["head_object"] = "AccessDenied"
        with self.assertRaisesRegex(self.b.Unavailable, "BACKUP_INVENTORY_UNCONFIRMED"):
            self.coordinator.open(self.scope)
        self.assertEqual([], self.ec2.invocations)
        self.assertIsNone(self.coordinator.authority.state().replacement)

    def promoted_writer_backups(self):
        """A promoted candidate whose next promotion step starts its backups."""
        from sql_backups import WriterLineage
        from scripts.sql_recovery.authority import Promotion, RetentionWitness
        from scripts.sql_recovery.promotion import PromotionCoordinator
        from scripts.sql_recovery.promotion_storage import BackupPromotion
        from scripts.sql_recovery.promotion_aws import AwsPromotion

        self.configure(cross=True, backup=True)
        self.coordinator.open(self.scope)
        old, hold, plan = self.coordinator.owned(self.scope)
        binding = self.b.Deployment(**plan["deployment"])
        candidate = replace(old.writer, instance_id=self.same.CANDIDATE, data_volume_id=self.s3_fixtures.DESTINATION,
                            root_volume_id=self.same.CANDIDATE_ROOT, availability_zone=binding.availability_zone,
                            provisioning_id=hold.attempt_id)
        proof = "c" * 64
        facts = {"fenceSha256": proof}
        promotion = Promotion(old.writer, old.generation, candidate, "start-sql-backups", self.b.canonical(facts))
        hold = replace(hold, continuation="{}", promotion=promotion)
        generation = old.generation + 1
        activation = self.time - 600
        witness = RetentionWitness(binding.account_id, binding.region, binding.vpc_id, generation, candidate,
                                   binding.availability_zone_id, self.same.CREATED, "", binding.data_key_arn,
                                   self.time, "10.0.1.50")
        self.coordinator.store.item = replace(old, writer=candidate, generation=generation, activated_at=activation,
                                              retention=witness, replacement=hold)
        writer = WriterLineage(generation, candidate.instance_id, candidate.provisioning_id, candidate.data_volume_id,
                               datetime.fromtimestamp(activation, timezone.utc))
        manifest, version = self.s3.publish(datetime.fromtimestamp(self.time - 240, timezone.utc), run="9" * 32, writer=writer)
        backup = BackupPromotion()
        flow = PromotionCoordinator(self.coordinator, AwsPromotion(self.coordinator.sources, None, None, {}, None, backups=backup))

        def invoke(start):
            state = self.coordinator.authority.state()
            return backup(flow, (self.scope, state, state.replacement, promotion, facts), plan, {}, start)

        return invoke, candidate, generation, manifest, version

    def test_backup_permit_that_expires_after_recording_its_intent_keeps_the_dispatch_reconcilable(self):
        invoke, *_ = self.promoted_writer_backups()
        store = self.coordinator.store
        commit = store.compare_and_set

        def expire_once_intent_is_recorded(expected, state):
            committed = commit(expected, state)
            if committed and state.pending is not None and state.pending.action == "start-sql-backups":
                self.time = state.lease.expires_at
            return committed

        store.compare_and_set = expire_once_intent_is_recorded
        self.assertEqual("POLL", invoke(True)["nextCommand"])
        pending = self.coordinator.authority.state().pending
        self.assertEqual("start-sql-backups", pending.action)
        row = self.coordinator.receipts.read(pending.target.operation_key)
        # The adapter keeps its dispatch record, so a later POLL can prove whether the command ran.
        self.assertIn("start-sql-backups", row["dispatches"])
        self.assertEqual([], self.ssm.arguments)

    def test_promotion_activates_the_candidate_runtime_with_the_bound_secret_before_commit(self):
        from test_runtime_activation import SECRET, activated
        from scripts.sql_recovery.authority import Promotion, WriterIdentity
        from scripts.sql_recovery.promotion import PromotionCoordinator
        from scripts.sql_recovery.promotion_aws import AwsPromotion
        from scripts.sql_recovery.promotion_storage import RuntimeActivationPromotion

        self.configure()
        self.coordinator.open(self.scope)
        self.run_operation(0, "START")
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.mount_original()
        self.complete_tls()
        self.run_operation(3, "START")
        self.complete_ssm()
        self.assertEqual("CANDIDATE_READY", self.run_operation(3, "POLL")["status"])
        state, hold, plan = self.coordinator.owned(self.scope)
        checkpoint = json.loads(hold.continuation)
        candidate = WriterIdentity(**checkpoint["candidate"])
        facts = {"fenceSha256": self.b.digest(checkpoint["fence"])}
        promotion = Promotion(state.writer, state.generation, candidate, "activate-sql-runtime", self.b.canonical(facts))
        self.coordinator.store.item = replace(state, replacement=replace(hold, promotion=promotion))
        flow = PromotionCoordinator(self.coordinator, AwsPromotion(self.coordinator.sources, None, None, {}, None,
                                                                   activation=RuntimeActivationPromotion(SECRET)))

        def invoke(start):
            current = self.coordinator.authority.state()
            return flow.port.activation(flow, (self.scope, current, current.replacement, promotion, facts), plan,
                                        checkpoint, start)

        self.assertEqual("POLL", invoke(True)["nextCommand"])
        pending = self.coordinator.authority.state().pending
        self.assertEqual(("activate-sql-runtime", candidate.instance_id), (pending.action, pending.target.instance_id))
        command = self.ssm.arguments[-1]
        binding = json.loads(base64.b64decode(command["Parameters"]["BindingBase64"][0]))
        self.assertEqual((["activate-runtime"], SECRET, state.generation + 1),
                         (command["Parameters"]["Action"], binding["runtimeSecret"], binding["generation"]))
        self.ssm.complete("Success", activated(binding, activatedAt=self.b.utc(self.time)))
        reply = invoke(False)
        self.assertEqual(("IN_PROGRESS", "connect-sql-runtime"), (reply["status"], reply["step"]))
        current = self.coordinator.authority.state()
        self.assertIsNone(current.pending)
        # The candidate is activated but not committed: the writer and generation are still the source's.
        self.assertEqual((state.writer, state.generation), (current.writer, current.generation))
        self.assertEqual(SECRET["versionId"], json.loads(current.replacement.promotion.evidence)["runtimeSecretVersionId"])
        self.assertEqual(1, sum(c["Parameters"]["Action"] == ["activate-runtime"] for c in self.ssm.arguments))

    def test_activation_rederives_a_legacy_fence_with_the_recorded_fence_time(self):
        # A hold stored before plans pinned the termination: activation must reuse the fence step's time, not now.
        from test_runtime_activation import SECRET
        from scripts.sql_recovery.authority import Promotion, WriterIdentity
        from scripts.sql_recovery.promotion import PromotionCoordinator
        from scripts.sql_recovery.promotion_aws import AwsPromotion
        from scripts.sql_recovery.promotion_storage import RuntimeActivationPromotion

        self.configure()
        self.coordinator.open(self.scope)
        self.run_operation(0, "START")
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.mount_original()
        self.complete_tls()
        self.run_operation(3, "START")
        self.complete_ssm()
        self.assertEqual("CANDIDATE_READY", self.run_operation(3, "POLL")["status"])
        state, hold, plan = self.coordinator.owned(self.scope)
        checkpoint = json.loads(hold.continuation)
        candidate = WriterIdentity(**checkpoint["candidate"])
        legacy = {key: value for key, value in plan.items() if key != "terminal_at"}
        facts = {"fenceSha256": self.b.digest(checkpoint["fence"]), "fencedAtEpoch": plan["terminal_at"]}
        promotion = Promotion(state.writer, state.generation, candidate, "activate-sql-runtime", self.b.canonical(facts))
        self.coordinator.store.item = replace(state, replacement=replace(hold, plan=json.dumps(legacy), promotion=promotion))
        flow = PromotionCoordinator(self.coordinator, AwsPromotion(self.coordinator.sources, None, None, {}, None,
                                                                   activation=RuntimeActivationPromotion(SECRET)))
        self.time += 120
        current = self.coordinator.authority.state()
        reply = flow.port.activation(flow, (self.scope, current, current.replacement, promotion, facts), legacy,
                                     checkpoint, True)
        self.assertEqual("POLL", reply["nextCommand"])
        self.assertEqual("activate-sql-runtime", self.coordinator.authority.state().pending.action)

    def test_activation_hours_later_rebuilds_the_fence_from_its_recorded_termination(self):
        # Review finding: a promotion continued more than an hour after the writer's termination re-derived the fence
        # from EC2, which no longer lists the instance, and stopped with PROMOTION_FENCE_CHANGED. It also depended on
        # fencedAtEpoch falling in the same second as the fence's own termination reading.
        from test_runtime_activation import SECRET
        from scripts.sql_recovery.authority import Promotion, WriterIdentity
        from scripts.sql_recovery.promotion import PromotionCoordinator
        from scripts.sql_recovery.promotion_aws import AwsPromotion
        from scripts.sql_recovery.promotion_storage import RuntimeActivationPromotion

        self.configure()
        self.coordinator.open(self.scope)
        self.run_operation(0, "START")
        self.assertEqual("SUCCEEDED", self.run_operation(0, "POLL")["status"])
        self.mount_original()
        self.complete_tls()
        self.run_operation(3, "START")
        self.complete_ssm()
        self.assertEqual("CANDIDATE_READY", self.run_operation(3, "POLL")["status"])
        state, hold, plan = self.coordinator.owned(self.scope)
        checkpoint = json.loads(hold.continuation)
        candidate = WriterIdentity(**checkpoint["candidate"])
        unpinned = {key: value for key, value in plan.items() if key != "terminal_at"}
        facts = {"fenceSha256": self.b.digest(checkpoint["fence"]), "fencedAtEpoch": plan["terminal_at"] + 1,
                 "fenceTerminalAt": plan["terminal_at"]}
        promotion = Promotion(state.writer, state.generation, candidate, "activate-sql-runtime", self.b.canonical(facts))
        self.coordinator.store.item = replace(state, replacement=replace(hold, plan=json.dumps(unpinned), promotion=promotion))
        flow = PromotionCoordinator(self.coordinator, AwsPromotion(self.coordinator.sources, None, None, {}, None,
                                                                   activation=RuntimeActivationPromotion(SECRET)))
        self.source_mode[0] = "missing"
        self.time += 3600
        # continueIncident reopens the same promotion with a new window before resuming it.
        current = self.coordinator.authority.state()
        current = self.coordinator.authority.reopen_promotion(current, current.lease.token, int(self.time) + 1200)
        reply = flow.port.activation(flow, (self.scope, current, current.replacement, promotion, facts), unpinned,
                                     checkpoint, True)
        self.assertEqual("POLL", reply.get("nextCommand"), reply)
        self.assertEqual("activate-sql-runtime", self.coordinator.authority.state().pending.action)

    def test_promotion_starts_backups_using_b_real_active_writer_operation(self):
        invoke, candidate, generation, manifest, version = self.promoted_writer_backups()
        self.ssm.lose = True
        self.assertEqual("POLL", invoke(True)["nextCommand"])
        self.ssm.complete("Success", {"status": "BACKUPS_STARTED", "instanceId": candidate.instance_id,
                                    "volumeId": candidate.data_volume_id, "generation": generation, "producer": "ENABLED",
                                    "firstRun": "REMOTE_VERIFIED", "manifestKey": manifest, "manifestVersion": version})
        self.assertEqual("confirm-ecs", invoke(False)["step"])
        state = self.coordinator.authority.state()
        self.assertIsNone(state.pending)
        self.assertEqual("backup-99999999", json.loads(state.replacement.promotion.evidence)["backupVersion"])
        self.assertEqual(1, len(self.ssm.arguments))
