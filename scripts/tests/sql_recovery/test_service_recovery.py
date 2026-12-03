"""Exercise the privileged service gateway without calling AWS or SQL."""

import ast
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
import hashlib
import json
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import Mock
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from scripts.sql_recovery.authority import AuthorityConflict, EffectResult, SqlWriterAuthority
from scripts.sql_recovery.package import package
from scripts.sql_recovery.service import (
    CommandReceipt, ObservationUnavailable, ServiceRecovery, Verification, read_request, wire_writer,
)
from scripts.sql_recovery.service_gateway import AwsServicePort
from test_authority_contract import MemoryStore, SOURCE, TARGET


ACCOUNT, REGION = "111122223333", "us-east-1"
EXECUTION = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:demo-dev-sql-incident-coordinator:"
DOCUMENT, VERSION = "demo-dev-sql-service-start", "3"
NOW = 1800000060
COMMAND = "01234567-89ab-4def-8123-0123456789ab"
HEALTHY = Verification(True, "passed", "sql-query-passed")
STOPPED = Verification(True, "failed", "connection-refused")
TLS_ERROR = Verification(True, "failed", "tls-handshake-failed")


def iso(seconds):
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def event_payload():
    fields = (ACCOUNT, REGION, "dev", SOURCE.instance_id, SOURCE.availability_zone, SOURCE.provisioning_id,
              SOURCE.root_volume_id, SOURCE.data_volume_id, 1, 0, NOW - 60)
    incident_id = hashlib.sha256("/".join(map(str, fields)).encode()).hexdigest()
    writer = wire_writer(SOURCE)
    return {
        "executionId": EXECUTION + "first",
        "event": {
            "account": ACCOUNT, "region": REGION, "source": "demo.sql-recovery", "detail-type": "SQL Writer Incident",
            "time": iso(NOW - 60), "detail": {
                "schema": "sql-writer-incident.v2", "account": ACCOUNT, "region": REGION, "environment": "dev",
                "incidentId": incident_id, "writer": writer.copy(), "writerGeneration": 1, "authorityVersion": 0,
                "scheduledAt": iso(NOW - 60), "lastObservedAt": iso(NOW - 60),
            },
        },
        "diagnosis": {
            "schema": "sql-incident-diagnosis.v2", "incidentId": incident_id, "writer": writer.copy(),
            "writerGeneration": 1, "authorityVersion": 0, "classification": "sqlServiceStopped",
            "disposition": "recommended", "strategy": "startSqlOnExistingInstance",
            "mutationAuthorized": False, "assessedAt": iso(NOW), "retryUntil": iso(NOW + 180),
        },
    }


def request(payload=None):
    return read_request(payload or event_payload(), ACCOUNT, REGION, EXECUTION, 240, NOW)


class Port:
    def __init__(self):
        self.verified = STOPPED
        self.sent = []
        self.command = None
        self.response_lost = False
        self.before_verify = lambda: None

    def verify(self, _):
        self.before_verify()
        return self.verified

    def dispatch(self, request, intent):
        self.sent.append((request, intent))
        if self.response_lost:
            raise ObservationUnavailable("lost response")
        return COMMAND

    def receipt(self, request, intent, command_id):
        # Result can be found by its unique comment when the response did not include an ID.
        assert (request, intent) in self.sent or self.command is None
        assert command_id in {None, COMMAND}
        return self.command


class ServiceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.store = MemoryStore()
        self.port = Port()
        self.request = request()
        self.authority = SqlWriterAuthority(self.store, clock=lambda: self.now)
        self.authority.register_initial(SOURCE)
        self.gateway = ServiceRecovery(self.store, self.port, DOCUMENT, VERSION, lambda: self.now)

    def completed(self, outcome="started", reason="service-active"):
        self.port.command = CommandReceipt(COMMAND, outcome, reason, iso(NOW + 20))
        self.now = NOW + 21

    def test_start_is_write_ahead_and_closes_only_after_a_fresh_healthy_probe(self):
        original = self.port.dispatch

        def check_pending(scope, intent):
            self.assertEqual(intent, self.store.load().pending)
            self.assertEqual(scope.token, self.store.load().lease.token)
            return original(scope, intent)

        self.port.dispatch = check_pending
        self.assertEqual("pending", self.gateway.start(self.request)["status"])
        self.completed()
        self.assertEqual("pending", self.gateway.reconcile(self.request)["status"])
        self.port.verified = HEALTHY
        self.assertEqual("recovered", self.gateway.reconcile(self.request)["status"])
        self.assertEqual(EffectResult.APPLIED, self.store.load().last_effect.result)
        self.assertIsNone(self.store.load().lease)
        self.assertEqual("recovered", self.gateway.reconcile(self.request)["status"])
        self.assertEqual(1, len(self.port.sent))

    def test_sql_recovered_before_dispatch_releases_without_mutation(self):
        self.port.verified = HEALTHY
        self.assertEqual("alreadyHealthy", self.gateway.start(self.request)["status"])
        self.assertIsNone(self.store.load().lease)
        self.assertIsNone(self.store.load().pending)
        self.assertEqual([], self.port.sent)

    def test_wrong_storage_maintenance_and_preflight_tls_block_dispatch(self):
        for result in (Verification(False, STOPPED.sql_outcome, STOPPED.sql_code), TLS_ERROR):
            with self.subTest(observation=result):
                self.store.item = replace(self.store.item, authority_version=0)
                self.port.verified = result
                self.assertEqual("blocked", self.gateway.start(self.request)["status"])
                self.assertIsNone(self.store.load().lease)
        self.assertEqual([], self.port.sent)

    def test_writer_or_authority_change_invalidates_the_operation(self):
        self.store.item = replace(self.store.item, writer=TARGET, generation=2)
        self.assertEqual("pending", self.gateway.start(self.request)["status"])
        self.assertEqual("rejected", self.gateway.reconcile(self.request)["status"])
        self.assertEqual([], self.port.sent)
        self.assertIsNone(self.store.load().lease)

    def test_lost_lease_during_preflight_does_not_dispatch(self):
        self.port.before_verify = lambda: setattr(self, "now", NOW + 180)
        self.assertEqual("pending", self.gateway.start(self.request)["status"])
        self.assertEqual([], self.port.sent)
        self.assertIsNone(self.store.load().pending)

    def test_known_start_failure_is_reconciled_without_fallback(self):
        self.gateway.start(self.request)
        self.completed("start-failed", "service-start-failed")
        result = self.gateway.reconcile(self.request)
        self.assertEqual(("failed", "service-start-failed"), (result["status"], result["reason"]))
        self.assertEqual(EffectResult.NOT_APPLIED, self.store.load().last_effect.result)
        self.assertIsNone(self.store.load().lease)

    def test_local_backup_refusal_proves_no_start_and_releases(self):
        self.gateway.start(self.request)
        self.completed("blocked", "backup-not-idle")
        self.assertEqual("blocked", self.gateway.reconcile(self.request)["status"])
        self.assertIsNone(self.store.load().pending)
        self.assertIsNone(self.store.load().lease)

    def test_lost_ssm_response_and_post_start_tls_failure_hold_then_reconcile(self):
        self.port.response_lost = True
        self.gateway.start(self.request)
        self.assertIsNone(self.store.load().pending_dispatch_id)
        self.gateway.start(self.request)
        self.assertEqual("pending", self.gateway.reconcile(self.request)["status"])
        self.now = NOW + 181
        with self.assertRaises(AuthorityConflict):
            self.authority.acquire(EXECUTION + "second", 1, 180, writer=SOURCE, generation=1)
        self.completed()
        self.now = NOW + 181
        for bad in (TLS_ERROR, Verification(True, "failed", "sql-layout-unverified")):
            self.port.verified = bad
            self.assertEqual("pending", self.gateway.reconcile(self.request)["status"])
            self.assertIsNotNone(self.store.load().pending)
        self.port.verified = HEALTHY
        self.assertEqual("recovered", self.gateway.reconcile(self.request)["status"])
        self.assertIsNone(self.store.load().pending)
        self.assertIsNone(self.store.load().lease)
        self.assertEqual(COMMAND, self.store.load().last_effect.dispatch_id)
        self.assertEqual(1, len(self.port.sent))

    def test_lost_intent_ack_never_permits_send_or_reissue(self):
        self.port.before_verify = lambda: setattr(self.store, "lose_ack", True)
        self.gateway.start(self.request)
        self.assertIsNotNone(self.store.load().pending)
        self.assertEqual("pending", self.gateway.start(self.request)["status"])
        self.assertEqual("pending", self.gateway.reconcile(self.request)["status"])
        self.assertEqual([], self.port.sent)

    def test_concurrent_gateway_invocations_with_same_execution_dispatch_once(self):
        barrier = Barrier(2)
        self.authority.acquire(self.request.execution_id, 0, 180, writer=SOURCE, generation=1)
        self.port.before_verify = lambda: barrier.wait(timeout=5)
        with ThreadPoolExecutor(2) as workers:
            results = list(workers.map(self.gateway.start, (self.request, self.request)))
        self.assertEqual(["pending", "pending"], [result["status"] for result in results])
        self.assertEqual(1, len(self.port.sent))

    def test_input_binds_storage_and_deadlines_and_rejects_root_only_writer(self):
        payload = event_payload()
        self.assertEqual(NOW + 90, self.request.dispatch_before)
        payload["event"]["detail"]["writer"]["dataVolumeId"] = SOURCE.root_volume_id
        with self.assertRaises(ValueError):
            request(payload)
        payload = event_payload()
        payload["event"]["detail"]["writer"]["provisioningId"] = "other"
        with self.assertRaises(ValueError):
            request(payload)
        self.now = NOW + 90
        self.assertEqual("rejected", self.gateway.start(self.request)["status"])
        self.assertIsNone(self.store.load().lease)


class ServiceTransportTests(unittest.TestCase):
    def test_ssm_readback_requires_the_exact_bound_command_and_host_receipt(self):
        ssm = Mock()
        scope = request()
        intent = scope.intent(DOCUMENT, VERSION)
        port = AwsServicePort(ssm, Mock(), "observer", DOCUMENT, VERSION, lambda: NOW + 40)
        comment = port.comment(intent)
        ssm.send_command.return_value = {"Command": {"CommandId": COMMAND}}
        ssm.list_command_invocations.return_value = {"CommandInvocations": [
            {"CommandId": COMMAND, "InstanceId": SOURCE.instance_id, "DocumentName": DOCUMENT, "Comment": comment}
        ]}
        body = {"schema": "sql-service-start.v1", "instanceId": SOURCE.instance_id,
                "provisioningId": SOURCE.provisioning_id, "dataVolumeId": SOURCE.data_volume_id,
                "status": "started", "reason": "service-active"}
        receipt = {"CommandId": COMMAND, "InstanceId": SOURCE.instance_id, "DocumentName": DOCUMENT,
                   "DocumentVersion": VERSION, "Comment": comment, "ResponseCode": 0, "Status": "Success",
                   "ExecutionStartDateTime": iso(NOW + 1), "ExecutionEndDateTime": iso(NOW + 20),
                   "StandardOutputContent": json.dumps(body)}
        ssm.get_command_invocation.return_value = receipt
        self.assertEqual(COMMAND, port.dispatch(scope, intent))
        self.assertEqual([SOURCE.data_volume_id], ssm.send_command.call_args.kwargs["Parameters"]["DataVolumeId"])
        self.assertEqual("started", port.receipt(scope, intent, None).status)
        for field, wrong in (("DocumentVersion", "4"), ("Comment", "other"), ("Status", "TimedOut"),
                             ("StandardOutputContent", json.dumps(dict(body, dataVolumeId=TARGET.data_volume_id)))):
            ssm.get_command_invocation.return_value = dict(receipt, **{field: wrong})
            self.assertIsNone(port.receipt(scope, intent, COMMAND))
        ssm.list_command_invocations.return_value["NextToken"] = "truncated"
        self.assertIsNone(port.receipt(scope, intent, None))
        ssm.send_command.assert_called_once()

    def test_packaging_is_repeatable_without_network_access(self):
        with tempfile.TemporaryDirectory() as scratch:
            self.assertEqual(package(Path(scratch) / "one.zip"), package(Path(scratch) / "two.zip"))

    def test_gateway_package_pins_the_in_tree_adapter_and_every_module_it_imports(self):
        storage = Path(__file__).resolve().parents[3] / "operations" / "sql-backup"
        local = {path.stem for folder in (storage, storage / "recovery", storage / "storage")
                 for path in folder.glob("*.py")}
        with tempfile.TemporaryDirectory() as scratch:
            manifest = Path(scratch) / "replacement-manifest.json"
            manifest.write_text("{}")
            archive = Path(scratch) / "gateway.zip"
            # Raises if any pinned adapter file differs from the reviewed source in this tree.
            package(archive, storage_source=storage, replacement_manifest=manifest)
            with ZipFile(archive) as bundle:
                roots = {name[:-3]: bundle.read(name) for name in bundle.namelist()
                         if "/" not in name and name.endswith(".py")}
        # package.py is bundled only for CONFIG_KEYS; its build and install paths run on the host.
        for name, source in roots.items():
            if name == "package":
                continue
            for node in ast.walk(ast.parse(source)):
                modules = ([alias.name for alias in node.names] if isinstance(node, ast.Import) else
                           [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 else [])
                for module in modules:
                    if module in local:
                        self.assertIn(module, set(roots), f"{name} imports {module}, which the gateway ZIP omits")
