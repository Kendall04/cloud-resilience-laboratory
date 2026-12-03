"""Exercise native EC2 wait and the boot-gated guest reboot with local doubles."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Barrier
import unittest
from unittest.mock import Mock

from test_authority_contract import MemoryStore, SOURCE, TARGET
from test_service_recovery import COMMAND, DOCUMENT, EXECUTION, NOW, VERSION, Port, event_payload, iso, request
from scripts.sql_recovery.authority import AuthorityConflict, EffectResult, SqlWriterAuthority
from scripts.sql_recovery.instance import Host, InstanceRecovery, NATIVE_WAIT_SECONDS
from scripts.sql_recovery.service import CommandReceipt, ServiceRecovery, Verification
from scripts.sql_recovery.service_gateway import AwsInstancePort


OLD_BOOT = "01234567-1111-4def-8123-0123456789ab"
NEW_BOOT = "01234567-2222-4def-8123-0123456789ab"
REBOOT_DOCUMENT = "demo-dev-sql-guest-reboot"
OBSERVE_DOCUMENT = "demo-dev-sql-host-observation"


def observed(*, system="passed", guest="passed", storage="passed", maintenance="passed",
             zone="passed", lifecycle="running", sql="connection-refused", identity=True, volume=True, native=True):
    checks = {"system": system, "guest": guest, "storage": storage, "maintenance": maintenance, "zone": zone}
    ready = identity and volume and lifecycle == "running" and all(
        checks[key] == "passed" for key in ("system", "guest", "storage", "maintenance"))
    return Verification(ready, "passed" if sql == "sql-query-passed" else "failed", sql,
                        {"lifecycle": lifecycle, **{name: {"outcome": value} for name, value in checks.items()}},
                        identity, volume, native)


class InstancePort(Port):
    def __init__(self):
        super().__init__()
        self.verified = observed(guest="failed")
        self.host = Host(OLD_BOOT, "stopped", True)
        self.verification_requests = []
        self.control_readback = None

    def verify(self, scope, **options):
        self.verification_requests.append((scope, options))
        self.before_verify()
        if options.get("control_only") and self.control_readback is not None:
            return self.control_readback
        return self.verified

    def observe_host(self, _):
        return self.host


class InstanceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.store = MemoryStore()
        self.authority = SqlWriterAuthority(self.store, clock=lambda: self.now)
        self.authority.register_initial(SOURCE)
        self.port = InstancePort()
        self.gateway = InstanceRecovery(self.store, self.port, REBOOT_DOCUMENT, VERSION, lambda: self.now)
        self.reboot = replace(request(), strategy="rebootGuest", boot_id=OLD_BOOT)
        self.native = replace(request(), strategy="waitForNativeEc2Recovery")

    def verify_new_boot(self, sql="sql-query-passed", service="running"):
        self.now = NOW + 75
        self.port.verified = observed(sql=sql)
        self.port.host = Host(NEW_BOOT, service, True)

    def test_native_waits_without_mutating_or_acquiring_authority(self):
        self.port.verified = observed(system="failed", guest="unknown")
        self.assertEqual("waitingNative", self.gateway.wait_native(self.native)["status"])
        self.port.verified = observed(system="unknown", guest="unknown")
        self.port.verified.ec2["system"]["code"] = "system-status-initializing"
        waiting = self.gateway.wait_native(self.native)
        self.assertEqual(("waitingNative", "ec2-health-checks-initializing"), (waiting["status"], waiting["reason"]))
        self.verify_new_boot()
        self.assertEqual("recovered", self.gateway.wait_native(self.native)["status"])
        self.assertEqual([], self.port.sent)
        self.assertEqual(0, self.store.load().authority_version)
        self.assertIsNone(self.store.load().lease)

    def test_native_maintenance_stopped_instance_unsupported_ebs_and_az_are_protected(self):
        for verification in (
            observed(lifecycle="stopped"), observed(system="failed", maintenance="failed"),
            observed(system="failed", native=False), observed(system="failed", storage="failed"),
            observed(system="failed", zone="failed"),
        ):
            with self.subTest(verification=verification):
                self.port.verified = verification
                self.assertEqual("blocked", self.gateway.wait_native(self.native)["status"])
        self.assertEqual([], self.port.sent)
        self.assertIsNone(self.store.load().lease)

    def test_native_absolute_timeout_and_authority_change_stop_waiting(self):
        self.now += NATIVE_WAIT_SECONDS
        self.assertEqual("native-recovery-budget-exhausted", self.gateway.wait_native(self.native)["reason"])
        self.now = NOW
        self.authority.acquire(EXECUTION + "other", 0, 180, writer=SOURCE, generation=1)
        self.assertEqual("rejected", self.gateway.wait_native(self.native)["status"])
        self.assertEqual([], self.port.sent)

    def test_authorized_reboot_records_effect_then_converges_to_same_writer(self):
        self.assertEqual("pendingReboot", self.gateway.reboot(self.reboot)["status"])
        pending = self.store.load().pending
        self.assertEqual("reboot-guest", pending.action)
        self.assertEqual(SOURCE, pending.target)
        self.verify_new_boot()
        self.assertEqual("recovered", self.gateway.reconcile(self.reboot)["status"])
        row = self.store.load()
        self.assertEqual(EffectResult.APPLIED, row.last_effect.result)
        self.assertEqual((SOURCE, 1), (row.writer, row.generation))
        self.assertIsNone(row.lease)
        self.assertEqual("recovered", self.gateway.reconcile(self.reboot)["status"])
        self.assertEqual(1, len(self.port.sent))

    def test_guest_transient_and_wrong_storage_never_dispatch(self):
        self.port.verified = observed(sql="sql-query-passed")
        self.assertEqual("alreadyHealthy", self.gateway.reboot(self.reboot)["status"])
        scope = replace(self.reboot, expected_version=1)
        self.port.verified = observed(guest="failed", volume=False)
        self.assertEqual("blocked", self.gateway.reboot(scope)["status"])
        self.assertEqual([], self.port.sent)

    def test_new_system_impairment_or_host_busy_blocks_guest_reboot(self):
        self.port.control_readback = observed(guest="failed", system="failed")
        self.assertEqual("guest-reboot-preconditions-changed", self.gateway.reboot(self.reboot)["reason"])
        self.port.host = Host(OLD_BOOT, "stopped", False)
        self.assertEqual("blocked", self.gateway.reboot(replace(self.reboot, expected_version=1))["status"])
        self.assertEqual([], self.port.sent)

    def test_lost_response_or_timeout_keeps_pending_until_the_bound_host_has_a_new_boot(self):
        self.port.response_lost = True
        self.gateway.reboot(self.reboot)
        self.assertIsNone(self.store.load().pending_dispatch_id)
        self.now = NOW + 421
        self.assertEqual("pendingReboot", self.gateway.reconcile(self.reboot)["status"])
        with self.assertRaises(AuthorityConflict):
            self.authority.acquire(EXECUTION + "other", 1, 180, writer=SOURCE, generation=1)
        self.verify_new_boot()
        self.now = NOW + 422
        self.assertEqual("recovered", self.gateway.reconcile(self.reboot)["status"])
        self.assertIsNone(self.store.load().pending)
        self.assertEqual(1, len(self.port.sent))

    def test_bound_terminal_refusal_can_settle_without_a_reboot(self):
        self.gateway.reboot(self.reboot)
        self.port.command = CommandReceipt(COMMAND, "blocked", "backup-not-idle", iso(NOW + 20))
        self.assertEqual("blocked", self.gateway.reconcile(self.reboot)["status"])
        self.assertEqual(EffectResult.NOT_APPLIED, self.store.load().last_effect.result)
        self.assertIsNone(self.store.load().lease)

    def test_sql_tls_failure_after_ec2_settles_reboot_but_does_not_close_incident(self):
        self.gateway.reboot(self.reboot)
        self.verify_new_boot(sql="tls-handshake-failed")
        self.assertEqual("same-writer-sql-or-tls-unverified", self.gateway.reconcile(self.reboot)["reason"])
        self.assertEqual(EffectResult.APPLIED, self.store.load().last_effect.result)
        self.assertIsNone(self.store.load().pending)

    def test_post_reboot_stopped_sql_reuses_service_gateway_and_advances_only_authority(self):
        self.gateway.reboot(self.reboot)
        self.verify_new_boot(sql="connection-refused", service="stopped")
        result = self.gateway.reconcile(self.reboot)
        self.assertEqual("sqlStopped", result["status"])
        follow_on = self.gateway.service_continuation(self.reboot, result)
        service_port = Port()
        service = ServiceRecovery(self.store, service_port, DOCUMENT, VERSION, lambda: self.now)
        service.start(follow_on)
        self.assertEqual("start-sql", self.store.load().pending.action)
        self.assertEqual((2, 1), (self.store.load().authority_version, self.store.load().generation))
        self.assertEqual(1, len(self.port.sent))
        self.assertEqual(1, len(service_port.sent))

    def test_concurrent_reboots_only_dispatch_once_with_the_same_or_another_execution(self):
        self.authority.acquire(self.reboot.execution_id, 0, 420, writer=SOURCE, generation=1)
        barrier = Barrier(2)
        self.port.before_verify = lambda: barrier.wait(timeout=5)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(self.gateway.reboot, (self.reboot, self.reboot)))
        self.assertEqual(["pendingReboot", "pendingReboot"], [result["status"] for result in results])
        self.gateway.reboot(replace(self.reboot, execution_id=EXECUTION + "other"))
        self.assertEqual(1, len(self.port.sent))

    def test_writer_change_before_reboot_cannot_grant_a_dispatch(self):
        self.store.item = replace(self.store.item, writer=TARGET, generation=2)
        self.gateway.reboot(self.reboot)
        self.assertEqual("rejected", self.gateway.reconcile(self.reboot)["status"])
        self.assertEqual([], self.port.sent)

    def test_reboot_recommendation_requires_a_valid_boot_id(self):
        envelope = event_payload()
        envelope["diagnosis"].update(classification="guestImpaired", strategy="rebootGuest",
                                     evidence={"host": {"bootId": OLD_BOOT}})
        self.assertEqual(OLD_BOOT, request(envelope).boot_id)
        envelope["diagnosis"]["evidence"]["host"]["bootId"] = "launch-time-is-not-identity"
        with self.assertRaises(ValueError):
            request(envelope)


class InstanceTransportTests(unittest.TestCase):
    def test_independent_host_observation_scopes_boot_to_current_volume_and_ssm_receipt(self):
        ssm = Mock()
        scope = request()
        transport = AwsInstancePort(ssm, Mock(), "probe", REBOOT_DOCUMENT, VERSION, lambda: NOW + 10,
                                    OBSERVE_DOCUMENT, VERSION, wait=lambda _: None)
        ssm.send_command.return_value = {"Command": {"CommandId": COMMAND}}
        host = {"schema": "sql-host-observation.v2", "bootId": NEW_BOOT, "backup": "idle", "serviceJobIdle": True,
                "sqlService": "running", "storage": {"instanceId": SOURCE.instance_id,
                "provisioningId": SOURCE.provisioning_id, "dataVolumeId": SOURCE.data_volume_id}}
        invocation = {"CommandId": COMMAND, "InstanceId": SOURCE.instance_id, "DocumentName": OBSERVE_DOCUMENT,
                      "DocumentVersion": VERSION, "Comment": "sql-instance-read:" + scope.incident_id,
                      "ResponseCode": 0, "Status": "Success",
                      "ExecutionStartDateTime": iso(NOW + 10), "ExecutionEndDateTime": iso(NOW + 12),
                      "StandardOutputContent": json.dumps(host)}
        ssm.get_command_invocation.side_effect = [{"Status": "Pending"}, invocation]
        self.assertEqual(Host(NEW_BOOT, "running", True), transport.observe_host(scope))
        self.assertNotIn("Parameters", ssm.send_command.call_args.kwargs)
        ssm.get_command_invocation.side_effect = None
        ssm.get_command_invocation.return_value = dict(invocation, DocumentVersion="99")
        self.assertIsNone(transport.observe_host(scope))
