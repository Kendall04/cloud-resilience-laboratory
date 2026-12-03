"""Certificate renewal of the commissioned writer with its backup producer paused, against the real adapter."""

from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import base64
import json
from types import SimpleNamespace
import unittest

import test_initial
from scripts.sql_recovery.lifecycle_gateway import observed_expiry
from scripts.sql_recovery.maintenance import RESUME_RESERVE_SECONDS, TlsMaintenance
from scripts.sql_recovery.monitor import TLS_KEY, epoch

EXECUTION = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:renew-1"
DAY = 86400


class MaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_initial.FirstWriterTests.setUpClass.__func__(cls)

    for name in ("prepare", "commission", "drive", "host_binding", "complete_host", "tls", "step", "run_lifecycle"):
        locals()[name] = getattr(test_initial.FirstWriterTests, name)
    del name

    def setUp(self):
        test_initial.FirstWriterTests.setUp(self)
        attempt = self.prepare()
        self.assertEqual("INITIALIZED", self.commission(attempt)["status"])
        self.writer_state = self.store.item
        self.expiry = self.time + 20 * DAY
        self.renewals = []
        self.statuses = {}
        self.refuse = False

        def issue(arn, event):
            if self.refuse:
                # The issuer refused, e.g. a CA mismatch: no receipt is ever written.
                raise self.b.Unavailable("TLS_ISSUER_RESULT_UNKNOWN")
            ref, command = event["authorizationRef"], event["commandId"]
            projection = self.projections[ref]
            registry = json.loads(json.dumps(asdict(self.store.item)))
            scope = self.verify_issuer_authority(projection, ref, registry, command,
                                                 datetime.fromtimestamp(self.time, timezone.utc), self.same.ACCOUNT,
                                                 "us-east-1")
            self.renewals.append(scope)
            issue_id = self.b.digest([scope["accountId"], scope["region"], scope["instanceId"], scope["generation"],
                                      scope["caDerSha256"], self.csr])
            self.issued["sql-tls-issue#" + issue_id] = {"bindingSha256": self.b.digest(scope), "csrSha256": self.csr,
                "certificateDer": "bGVhZg==", "rootDer": "cm9vdA==", "notAfter": "2027-02-24T15:00:00Z"}
            return issue_id

        self.maintenance = TlsMaintenance(
            self.store, self.b.DynamoReceipts(self.table, "fixture"), self.writer.sources, self.settings,
            lambda: self.time, tls_transport=SimpleNamespace(issue=issue, receipt=self.issued.get),
            persist_tls_authorization=lambda value: self.projections.setdefault(value["authorizationRef"], value),
            certificate=lambda state: self.expiry, execution_status=self.statuses.get)

    def renew(self, host, *, rounds=30, execution=EXECUTION):
        command, reply = "START", None
        for _ in range(rounds):
            reply = self.maintenance.run(command, enabled=True, execution=execution)
            if "nextCommand" not in reply:
                return reply
            if self.ssm.commands and self.ssm.commands[-1]["CommandId"] not in self.ssm.invocations:
                host()
            command = reply["nextCommand"]
        self.fail(f"maintenance did not settle: {reply}")

    def host(self, *, pause="BACKUPS_PAUSED", install="TLS_RENEWED", csr="CSR_PREPARED"):
        def reply():
            command, binding = self.host_binding()
            action = command["Parameters"]["Action"][0]
            writer = self.store.item.writer
            identity = {"instanceId": writer.instance_id, "volumeId": writer.data_volume_id, "generation": 1}
            if action == "pause-backups":
                if pause == "BACKUP_JOB_ACTIVE":
                    self.complete_host(dict(identity, status="FAILED", code=pause, producer="INHIBITED"),
                                       status="Failed")
                else:
                    self.complete_host(dict(identity, status=pause, producer="INHIBITED",
                                            lastJob="REMOTE_VERIFIED_CLEANUP_VERIFIED"))
            elif action == "resume-backups":
                self.complete_host(dict(identity, status="BACKUPS_RESUMED", producer="ENABLED",
                                        lastJob="OPERATOR_RESUMED"))
            elif action == "prepare-csr" and csr != "CSR_PREPARED":
                self.complete_host({"bindingSha256": self.b.digest(binding), "status": csr}, "manageSqlTls")
            elif action == "prepare-csr":
                self.csr = sha256(b"renewal-csr").hexdigest()
                self.complete_host({"bindingSha256": self.b.digest(binding), "status": "CSR_PREPARED",
                                    "csrSha256": self.csr, "csrDer": base64.b64encode(b"renewal-csr").decode()},
                                   "manageSqlTls")
            else:
                result = {"bindingSha256": self.b.digest(binding), "status": install,
                          "certificateSha256": sha256(b"leaf").hexdigest()}
                if install == "TLS_ROLLED_BACK":
                    result["activeCertificateSha256"] = sha256(b"first-leaf").hexdigest()
                self.complete_host(result, "manageSqlTls")
        return reply

    def actions(self, start=0):
        return [command["Parameters"]["Action"][0] for command in self.ssm.commands[start:]]

    def test_a_current_certificate_needs_no_lease_and_no_effect(self):
        self.expiry = self.time + 60 * DAY
        before = (self.store.item, len(self.ssm.commands))
        reply = self.maintenance.run("START", enabled=True, execution=EXECUTION)
        self.assertEqual(("CURRENT", "TLS_RENEWAL_NOT_DUE"), (reply["status"], reply["code"]))
        self.assertEqual(before, (self.store.item, len(self.ssm.commands)))

    def test_an_empty_lab_ends_the_daily_run_without_polling(self):
        self.store.item = None
        reply = self.maintenance.run("START", enabled=True, execution=EXECUTION)
        self.assertEqual(("INACTIVE", "SQL_WRITER_NOT_REGISTERED"), (reply["status"], reply["code"]))
        self.assertNotIn("nextCommand", reply)

    def test_due_renewal_pauses_renews_and_resumes_under_one_lease(self):
        start = len(self.ssm.commands)
        done = self.renew(self.host())
        self.assertEqual(("RENEWED", "TLS_RENEWED"), (done["status"], done["code"]), done)
        self.assertEqual(["pause-backups", "prepare-csr", "install-tls", "resume-backups"], self.actions(start))
        self.assertEqual(1, len(self.renewals))
        self.assertEqual(("MAINTENANCE", 1), (self.renewals[0]["mode"], self.renewals[0]["generation"]))
        state = self.store.item
        # The lease is released and every permit was settled; the writer and generation never change.
        self.assertEqual((None, None, self.writer_state.writer, 1),
                         (state.lease, state.pending, state.writer, state.generation))
        self.assertEqual(self.writer_state.authority_version + 1, state.authority_version)

    def test_a_running_backup_defers_the_renewal_and_still_resumes_the_producer(self):
        start = len(self.ssm.commands)
        done = self.renew(self.host(pause="BACKUP_JOB_ACTIVE"))
        self.assertEqual(("BLOCKED", "TLS_RENEWAL_DEFERRED_BACKUP_ACTIVE"), (done["status"], done["code"]))
        self.assertEqual(["pause-backups", "resume-backups"], self.actions(start))
        self.assertIsNone(self.store.item.lease)

    def test_a_rolled_back_renewal_is_a_failure_that_resumes_the_producer(self):
        start = len(self.ssm.commands)
        done = self.renew(self.host(install="TLS_ROLLED_BACK"))
        self.assertEqual(("BLOCKED", "TLS_ROLLED_BACK"), (done["status"], done["code"]), done)
        self.assertEqual(["pause-backups", "prepare-csr", "install-tls", "resume-backups"], self.actions(start))

    def test_a_refused_issuance_settles_after_its_deadline_and_the_producer_resumes_in_the_same_lease(self):
        from tls_steps import ISSUER_SETTLE_SECONDS

        start = len(self.ssm.commands)
        self.refuse = True
        host, command, reply = self.host(), "START", None
        for _ in range(20):
            reply = self.maintenance.run(command, enabled=True, execution=EXECUTION)
            if self.store.item.pending and self.store.item.pending.action == "issue-sql-certificate":
                break
            if self.ssm.commands and self.ssm.commands[-1]["CommandId"] not in self.ssm.invocations:
                host()
            command = reply["nextCommand"]
        self.assertEqual("UNKNOWN", reply["status"], reply)
        lease = self.store.item.lease.expires_at
        # Until the TLS deadline plus the issuer's own bound has passed, a late signature is still possible.
        self.time = lease - RESUME_RESERVE_SECONDS + ISSUER_SETTLE_SECONDS - 1
        self.assertEqual("UNKNOWN", self.maintenance.run("POLL", enabled=True, execution=EXECUTION)["status"])
        self.assertEqual("issue-sql-certificate", self.store.item.pending.action)
        self.time += 1
        done = self.renew(host)
        self.assertEqual(("BLOCKED", "TLS_ISSUANCE_NOT_APPLIED"), (done["status"], done["code"]), done)
        # The install was never sent, so SQL was untouched and the producer was resumed before the lease ended.
        self.assertEqual(["pause-backups", "prepare-csr", "resume-backups"], self.actions(start))
        state = self.store.item
        self.assertEqual((None, None, "resume-sql-backups"), (state.lease, state.pending, state.last_effect.intent.action))
        self.assertLess(self.time, lease)
        self.assertFalse(TlsMaintenance.resume_owed(state))

    def test_unsettled_pause_keeps_the_lease_and_never_starts_the_renewal(self):
        start = len(self.ssm.commands)
        self.maintenance.run("START", enabled=True, execution=EXECUTION)
        command, _ = self.host_binding()
        self.ssm.complete("Failed", {"status": "UNKNOWN", "code": "BACKUP_PAUSE_RESULT_UNKNOWN"}, command=command)
        reply = self.maintenance.run("POLL", enabled=True, execution=EXECUTION)
        self.assertEqual("UNKNOWN", reply["status"])
        self.assertIsNotNone(self.store.item.lease)
        self.assertEqual("pause-sql-backups", self.store.item.pending.action)
        self.assertEqual(["pause-backups"], self.actions(start))
        # Another execution cannot take the writer while that effect is unsettled.
        other = self.maintenance.run("START", enabled=True, execution=EXECUTION + "-other")
        self.assertEqual(("BLOCKED", "TLS_RENEWAL_DEFERRED_PROTECTED_WORK"), (other["status"], other["code"]))

    def test_a_maintenance_whose_window_closed_after_the_pause_is_resumed_by_the_next_run(self):
        start = len(self.ssm.commands)
        self.maintenance.run("START", enabled=True, execution=EXECUTION)
        self.host()()
        self.assertEqual("TLS_MAINTENANCE_STEP_VERIFIED", self.maintenance.run("POLL", enabled=True,
                                                                               execution=EXECUTION)["code"])
        # The execution ends here; its lease expires with the producer paused and nothing pending.
        self.time += 1501
        self.expiry = self.time + 60 * DAY
        self.assertEqual("pause-sql-backups", self.store.item.last_effect.intent.action)
        done = self.renew(self.host(csr="TLS_RENEWAL_NOT_DUE"), execution=EXECUTION + "-next")
        self.assertEqual(("CURRENT", "TLS_RENEWAL_NOT_DUE"), (done["status"], done["code"]), done)
        self.assertEqual(["pause-backups", "pause-backups", "prepare-csr", "resume-backups"], self.actions(start))
        self.assertEqual([], self.renewals)
        self.assertEqual("resume-sql-backups", self.store.item.last_effect.intent.action)
        self.assertIsNone(self.store.item.lease)
        # Once resumed, a current certificate needs nothing again.
        before = len(self.ssm.commands)
        reply = self.maintenance.run("START", enabled=True, execution=EXECUTION + "-later")
        self.assertEqual(("CURRENT", before), (reply["status"], len(self.ssm.commands)))

    def test_an_ended_execution_is_read_back_under_its_own_token_and_never_redispatched(self):
        start = len(self.ssm.commands)
        self.maintenance.run("START", enabled=True, execution=EXECUTION)
        self.host()()
        # The execution ends before reading the receipt; its intent stays pending past the lease.
        self.time += 1501
        self.expiry = self.time + 60 * DAY
        self.statuses[EXECUTION] = "RUNNING"
        blocked = self.maintenance.run("START", enabled=True, execution=EXECUTION + "-next")
        self.assertEqual("TLS_RENEWAL_DEFERRED_PROTECTED_WORK", blocked["code"])
        self.assertEqual("pause-sql-backups", self.store.item.pending.action)
        self.statuses[EXECUTION] = "ABORTED"
        done = self.renew(self.host(csr="TLS_RENEWAL_NOT_DUE"), execution=EXECUTION + "-next")
        self.assertEqual(("CURRENT", "TLS_RENEWAL_NOT_DUE"), (done["status"], done["code"]), done)
        # One pause was settled by readback; the next run paused again under its own lease and resumed.
        self.assertEqual(["pause-backups", "pause-backups", "prepare-csr", "resume-backups"], self.actions(start))
        self.assertEqual((None, None), (self.store.item.lease, self.store.item.pending))


class ObservedExpiryTests(unittest.TestCase):
    def test_only_the_current_writers_observation_decides_the_renewal(self):
        state = SimpleNamespace(generation=2, writer=SimpleNamespace(instance_id="i-22222222222222222"))
        reply = {}

        def get_item(**args):
            self.assertEqual(({"writer_key": {"S": TLS_KEY}}, True), (args["Key"], args["ConsistentRead"]))
            return reply

        dynamodb = SimpleNamespace(get_item=get_item)
        self.assertIsNone(observed_expiry(dynamodb, "table", state))
        leaf = {"notAfter": "2027-01-01T00:00:00Z", "sha256": "0" * 64}
        reply["Item"] = {"writer_scope": {"S": "1:i-11111111111111111"}, "last_certificate": {"S": json.dumps(leaf)}}
        self.assertIsNone(observed_expiry(dynamodb, "table", state))
        reply["Item"]["writer_scope"] = {"S": "2:i-22222222222222222"}
        self.assertEqual(epoch(leaf["notAfter"]), observed_expiry(dynamodb, "table", state))
        reply["Item"]["last_certificate"] = {"S": "null"}
        self.assertIsNone(observed_expiry(dynamodb, "table", state))


if __name__ == "__main__":
    unittest.main()
