"""An ended incident continues under its own token: one claimant, readback first, no relaunch."""

from dataclasses import asdict, replace
import json
import re
from types import SimpleNamespace
import unittest

import test_promotion
from test_authority_contract import MemoryStore, SOURCE, TARGET
from scripts.sql_recovery.authority import ReplacementHold, SqlWriterAuthority
from scripts.sql_recovery.continuation import ABANDONED, IncidentContinuation, IncidentJournal
from scripts.sql_recovery.lifecycle import request, retirement_identities
from scripts.sql_recovery.replacement import PREPARE_INSTANCE, PREPARE_VOLUME, PROVISION_TLS
from scripts.sql_recovery.replacement_sources import SourceRejected
from scripts.sql_recovery.service import RecoveryRequest

INCIDENT = "a" * 64
OWNER = "execution-one"
PREFIX = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:"


class JournalTable:
    """The incident row with the conditional semantics of the expressions the journal writes."""

    def __init__(self, item):
        self.item, self.lose_ack = item, False

    def get_item(self, **args):
        return {"Item": json.loads(json.dumps(self.item))} if self.item else {}

    def transact_write_items(self, TransactItems):
        (write,) = TransactItems
        update = write["Update"]
        values = update["ExpressionAttributeValues"]
        for clause in update["ConditionExpression"].split(" AND "):
            absent = re.fullmatch(r"attribute_not_exists\((\w+)\)", clause)
            if absent:
                ok = absent[1] not in self.item
            else:
                name, operator, value = clause.split(" ")
                ok = (self.item.get(name) == values[value]) == (operator == "=")
            if not ok:
                raise RuntimeError("ConditionalCheckFailed")
        for assignment in update["UpdateExpression"].removeprefix("SET ").split(", "):
            name, value = assignment.split(" = ")
            self.item[name] = values[value]
        if self.lose_ack:
            self.lose_ack = False
            raise TimeoutError()


class Harness:
    """A promotion candidate whose original execution ended, from the promotion contract tests."""

    def __init__(self, test):
        promotion = test_promotion.PromotionTests()
        promotion.configure()
        self.promotion = promotion
        self.store, self.scope, self.replacement = promotion.store, promotion.scope, promotion.replacement
        self.statuses = {OWNER: "ABORTED"}
        self.table = JournalTable({"writer_key": {"S": f"sql-incident#{INCIDENT}"}, "incident_id": {"S": INCIDENT},
                                   "execution_id": {"S": OWNER}, "incident_status": {"S": "interrupted"},
                                   "diagnosis": {"S": "{}"}})
        self.journal = IncidentJournal(self.table, "table")
        self.flow = IncidentContinuation(self.store, self.journal, self.statuses.get, lambda item, owner: self.scope,
                                         lambda: promotion.now, replacement=self.replacement, promotion=promotion.flow)

    def run(self, execution, command="START"):
        self.replacement.verify_incident = self.flow.claimed(execution)
        return self.flow.run(INCIDENT, execution, command, enabled=True, promotion_enabled=True)

    def drive(self, execution, *, rounds=40):
        command, reply = "START", None
        for _ in range(rounds):
            reply = self.run(execution, command)
            if "nextCommand" not in reply:
                return reply
            command = reply["nextCommand"]
            self.promotion.now += 12  # The workflow waits between calls.
        raise AssertionError(f"continuation did not settle: {reply}")


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.promotion.now = 200  # The preparation lease ended long ago.

    def test_operator_request_names_one_incident(self):
        self.assertEqual({"operation": "continueIncident", "requestId": INCIDENT, "deleteDataVolumes": []},
                         request({"operation": "continueIncident", "incidentId": INCIDENT}, PREFIX + "c", PREFIX))
        self.assertEqual({"operation": "discardCandidate", "requestId": INCIDENT, "deleteDataVolumes": []},
                         request({"operation": "discardCandidate", "incidentId": INCIDENT}, PREFIX + "c", PREFIX))
        for value in ({"operation": "continueIncident", "incidentId": "A" * 64},
                      {"operation": "continueIncident", "incidentId": INCIDENT, "deleteDataVolumes": []}):
            with self.assertRaisesRegex(SourceRejected, "UNVERIFIED"):
                request(value, PREFIX + "c", PREFIX)

    def test_a_running_or_unverifiable_execution_is_never_continued(self):
        before = self.h.store.load()
        for status in ("RUNNING", None):
            self.h.statuses[OWNER] = status
            with self.assertRaisesRegex(SourceRejected, "INCIDENT_EXECUTION_NOT_TERMINAL"):
                self.h.run("continuation-1")
        self.assertNotIn("continuation_execution", self.h.table.item)
        self.assertEqual(before, self.h.store.load())
        self.assertEqual("INCIDENT_CONTINUATION_NOT_CLAIMED", self.h.run("continuation-1", "POLL")["code"])

    def test_candidate_awaiting_promotion_is_promoted_under_the_original_token(self):
        done = self.h.drive("continuation-1")
        self.assertEqual(("RECOVERED", "WRITER_PROMOTION_VERIFIED"), (done["status"], done["code"]), done)
        self.assertEqual((OWNER, 1), (done["receipt"]["executionId"], done["receipt"]["authorityVersion"]))
        state = self.h.store.load()
        self.assertEqual((TARGET, 2, None, None), (state.writer, state.generation, state.replacement, state.lease))
        self.assertEqual({"S": "recovered"}, self.h.table.item["incident_status"])
        self.assertEqual({"S": "continuation-1"}, self.h.table.item["continuation_execution"])
        # A repeat returns the recorded promotion; another continuation finds nothing left to do.
        self.assertEqual("RECOVERED", self.h.run("continuation-1", "POLL")["status"])
        self.assertEqual("INCIDENT_ALREADY_RECOVERED", self.h.run("continuation-2")["code"])

    def test_a_promotion_finished_by_the_ended_execution_only_closes_the_journal(self):
        promotion = self.h.promotion
        promotion.now = 121
        promotion.until("verify-ecs")
        promotion.now += 2  # The workflow waits out the DNS TTL before verifying ECS.
        promotion.until("complete")
        receipt = promotion.run_command()["receipt"]
        actions = list(promotion.port.actions)
        # The original execution stopped before recording the outcome.
        self.assertEqual({"S": "interrupted"}, self.h.table.item["incident_status"])
        done = self.h.run("continuation-1")
        self.assertEqual(("RECOVERED", receipt), (done["status"], done["receipt"]))
        self.assertEqual({"S": "recovered"}, self.h.table.item["incident_status"])
        # The journal keeps the workflow's own shape, so the timeline reads the promotion milestones.
        recorded = json.loads(self.h.table.item["promotion"]["S"])
        self.assertEqual(("PROMOTED", receipt), (recorded["status"], recorded["receipt"]))
        self.assertEqual(actions, promotion.port.actions)

    def test_one_claimant_at_a_time_and_a_bounded_number_of_continuations(self):
        self.h.promotion.port.suspended = True  # ECS never verifies, so each continuation stops at the window.
        self.h.statuses["continuation-1"] = "RUNNING"
        self.h.run("continuation-1")
        self.assertEqual({"S": "continuation-1"}, self.h.table.item["continuation_execution"])
        with self.assertRaisesRegex(SourceRejected, "NOT_TERMINAL"):
            self.h.run("continuation-2")
        self.assertFalse(self.h.replacement.verify_incident(self.h.scope))
        self.h.statuses["continuation-1"] = "FAILED"
        self.h.run("continuation-2")
        self.assertEqual({"N": "2"}, self.h.table.item["continuations"])
        # The earlier claimant can no longer act for the token.
        self.assertEqual("INCIDENT_CONTINUATION_NOT_CLAIMED", self.h.run("continuation-1", "POLL")["code"])
        self.h.statuses.update({"continuation-2": "TIMED_OUT", "continuation-3": "ABORTED"})
        self.h.run("continuation-3")
        with self.assertRaisesRegex(SourceRejected, "EXHAUSTED"):
            self.h.run("continuation-4")

    def test_a_lost_claim_acknowledgement_is_settled_by_readback(self):
        self.h.table.lose_ack = True
        self.h.run("continuation-1")
        self.assertEqual(({"S": "continuation-1"}, {"N": "1"}),
                         (self.h.table.item["continuation_execution"], self.h.table.item["continuations"]))

    def test_an_interrupted_promotion_gets_a_new_window_and_finishes_the_same_candidate(self):
        promotion = self.h.promotion
        promotion.now = 121
        promotion.until("publish-sql-writer")
        # The original execution stops; its promotion window closes with nothing pending.
        promotion.now += 3600
        self.assertEqual("PROMOTION_MUTATION_WINDOW_CLOSED", promotion.run_command()["code"])
        reserved = self.h.store.load().replacement
        done = self.h.drive("continuation-1")
        self.assertEqual("RECOVERED", done["status"], done)
        self.assertEqual(reserved.attempt_id, done["receipt"]["attemptId"])
        self.assertEqual(["network", "dns", "retire-dlm", "select-dlm"], [a for a, _ in promotion.port.actions])

    def test_a_pending_effect_is_read_back_before_anything_else(self):
        promotion = self.h.promotion
        promotion.now = 121
        promotion.port.fail_dns_ack = True
        promotion.until("publish-sql-writer")
        self.assertEqual("UNKNOWN", promotion.run_command()["status"])
        pending = self.h.store.load().pending
        self.assertIsNotNone(pending)
        promotion.now += 3600
        promotion.port.fail_dns_ack = False
        reply = self.h.run("continuation-1")
        # Readback settled the lost DNS acknowledgement: the record was not changed a second time.
        self.assertIsNone(self.h.store.load().pending)
        self.assertEqual(1, [a for a, _ in promotion.port.actions].count("dns"))
        self.assertIn(reply["status"], {"IN_PROGRESS", "UNKNOWN"})
        self.assertEqual("RECOVERED", self.h.drive("continuation-1")["status"])
        self.assertEqual(1, [a for a, _ in promotion.port.actions].count("dns"))

    def test_service_effects_are_left_for_review(self):
        state = self.h.store.load()
        self.h.store.item = replace(state, replacement=None)
        reply = self.h.run("continuation-1")
        self.assertEqual(("BLOCKED", "INCIDENT_EFFECT_REQUIRES_REVIEW"), (reply["status"], reply["code"]))
        self.h.store.item = replace(state, lease=None)
        with self.assertRaisesRegex(SourceRejected, "NO_PROTECTED_WORK"):
            self.h.run("continuation-2")


class ServiceContinuationTests(unittest.TestCase):
    """A start-sql effect left pending by an ended execution, settled by the service flow's own readback."""

    def setUp(self):
        import test_service_recovery as service

        self.service = service
        self.now = service.NOW
        self.store = MemoryStore()
        self.port = service.Port()
        self.request = service.request()
        SqlWriterAuthority(self.store, clock=lambda: self.now).register_initial(SOURCE)
        self.gateway = service.ServiceRecovery(self.store, self.port, service.DOCUMENT, service.VERSION,
                                               lambda: self.now)
        self.port.response_lost = True
        self.assertEqual("pending", self.gateway.start(self.request)["status"])
        self.now += 600  # The execution ended; its lease has expired with the intent pending.
        self.table = JournalTable({"writer_key": {"S": "sql-incident#" + self.request.incident_id},
                                   "incident_id": {"S": self.request.incident_id},
                                   "execution_id": {"S": self.request.execution_id},
                                   "incident_status": {"S": "interrupted"}, "diagnosis": {"S": "{}"}})
        replacement = SimpleNamespace(authority=SqlWriterAuthority(self.store, clock=lambda: self.now))
        self.flow = IncidentContinuation(self.store, IncidentJournal(self.table, "table"),
                                         {self.request.execution_id: "ABORTED"}.get, lambda item, owner: self.request,
                                         lambda: self.now, replacement=replacement, promotion=None,
                                         service=self.gateway.reconcile)

    def run_continuation(self, command="START"):
        return self.flow.run(self.request.incident_id, "continuation-1", command, enabled=True, promotion_enabled=True)

    def test_an_unconfirmed_start_is_read_back_and_never_sent_again(self):
        reply = self.run_continuation()
        self.assertEqual(("UNKNOWN", "SERVICE_READBACK_REQUIRED", "POLL"),
                         (reply["status"], reply["code"], reply["nextCommand"]))
        self.port.command = self.service.CommandReceipt(self.service.COMMAND, "started", "service-active",
                                                        self.service.iso(self.now))
        self.port.verified = self.service.HEALTHY
        reply = self.run_continuation("POLL")
        self.assertEqual(("RECOVERED", "SERVICE_RECOVERY_VERIFIED"), (reply["status"], reply["code"]), reply)
        self.assertEqual(1, len(self.port.sent))
        self.assertEqual({"S": "recovered"}, self.table.item["incident_status"])
        self.assertIn("recovery", self.table.item)
        state = self.store.load()
        self.assertEqual((None, None), (state.pending, state.lease))

    def test_a_blocked_start_releases_nothing_silently_and_reports_why(self):
        self.port.command = self.service.CommandReceipt(self.service.COMMAND, "blocked", "backup-job-active",
                                                        self.service.iso(self.now))
        reply = self.run_continuation()
        self.assertEqual(("BLOCKED", "SERVICE_RECOVERY_NOT_COMPLETED"), (reply["status"], reply["code"]), reply)
        self.assertEqual(1, len(self.port.sent))


class PartialCandidate:
    """A replacement that launched and mounted a candidate, then ran out of time before TLS."""

    def __init__(self, store, clock):
        self.authority = SqlWriterAuthority(store, clock=clock)
        self.rows = {PREPARE_INSTANCE: {"status": "SUCCEEDED", "code": "SQL_INSTANCE_PREPARED", "result": {
                         "instanceId": TARGET.instance_id, "availabilityZone": TARGET.availability_zone,
                         "provisioningId": TARGET.provisioning_id, "rootVolumeId": TARGET.root_volume_id}},
                     PREPARE_VOLUME: {"status": "SUCCEEDED", "code": "VOLUME_MOUNTED",
                                      "result": {"volumeId": TARGET.data_volume_id}},
                     PROVISION_TLS: {"status": "IN_PROGRESS", "code": "TLS_CSR_VERIFIED"}}
        self.invoked = []
        self.reply = {"status": "UNKNOWN", "code": "REPLACEMENT_READBACK_DEADLINE"}

    def read(self, scope, hold, operation):
        return self.rows.get(operation)

    def confirmed(self, scope, hold, operation):
        row = self.rows.get(operation)
        if not row or row["status"] != "SUCCEEDED":
            raise SourceRejected("TECHNICAL_PREREQUISITE_UNVERIFIED")
        return row["result"]

    def invoke(self, scope, operation, command, *, enabled):
        self.invoked.append((operation, command))
        return dict(self.reply, operation=operation)


class AbandonmentTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.store = MemoryStore()
        self.replacement = PartialCandidate(self.store, lambda: self.now)
        authority = self.replacement.authority
        writer = authority.register_initial(SOURCE)
        self.scope = RecoveryRequest(INCIDENT, OWNER, SOURCE, 1, 0, 90, 110, "evaluateReplacement")
        self.hold = ReplacementHold(INCIDENT, TARGET.provisioning_id, "b" * 64, "{}")
        authority.reserve_replacement(writer, self.scope.token, self.hold, 120)
        self.now = 500
        self.table = JournalTable({"writer_key": {"S": f"sql-incident#{INCIDENT}"}, "incident_id": {"S": INCIDENT},
                                   "execution_id": {"S": OWNER}, "incident_status": {"S": "inProgress"},
                                   "diagnosis": {"S": "{}"}})
        self.flow = IncidentContinuation(self.store, IncidentJournal(self.table, "table"),
                                         {OWNER: "FAILED"}.get, lambda item, owner: self.scope, lambda: self.now,
                                         replacement=self.replacement, promotion=None)

    def test_a_candidate_incomplete_after_its_deadline_is_abandoned_only_for_retirement(self):
        reply = self.flow.run(INCIDENT, "continuation-1", "START", enabled=True, promotion_enabled=True)
        self.assertEqual(("BLOCKED", "CANDIDATE_ABANDONED", True),
                         (reply["status"], reply["code"], reply["requiresRetirement"]))
        self.assertEqual([(PROVISION_TLS, "START")], self.replacement.invoked)
        state = self.store.load()
        record = json.loads(state.replacement.continuation)
        self.assertEqual((ABANDONED, asdict(TARGET)), (record["schema"], record["candidate"]))
        # The hold stays: no other replacement, promotion or relaunch can start.
        self.assertEqual(self.hold.attempt_id, state.replacement.attempt_id)
        again = self.flow.run(INCIDENT, "continuation-1", "POLL", enabled=True, promotion_enabled=True)
        self.assertEqual("CANDIDATE_ABANDONED", again["code"])
        self.assertEqual(1, len(self.replacement.invoked))
        promotion = test_promotion.PromotionCoordinator(SimpleNamespace(
            authority=self.replacement.authority, clock=lambda: self.now, b=None, binding_digest="b" * 64,
            reply=lambda scope, status, code, **values: {"status": status, "code": code}), None)
        with self.assertRaisesRegex(SourceRejected, "CANDIDATE_ABANDONED"):
            promotion.run(self.scope, "START", enabled=True)
        # Retirement removes the source writer and the partial candidate together.
        self.assertEqual([asdict(SOURCE), asdict(TARGET)], retirement_identities(state, self.now))

    def test_a_recorded_preparation_failure_is_final_and_abandons_the_launched_candidate(self):
        # e.g. an issuance settled as not applied after its TLS deadline.
        self.replacement.reply = {"status": "FAILED", "code": "TLS_ISSUANCE_NOT_APPLIED"}
        reply = self.flow.run(INCIDENT, "continuation-1", "START", enabled=True, promotion_enabled=True)
        self.assertEqual(("BLOCKED", "CANDIDATE_ABANDONED"), (reply["status"], reply["code"]))
        self.assertEqual(ABANDONED, json.loads(self.store.load().replacement.continuation)["schema"])

    def test_a_candidate_without_a_confirmed_launch_keeps_its_hold_for_review(self):
        del self.replacement.rows[PREPARE_INSTANCE]
        reply = self.flow.run(INCIDENT, "continuation-1", "START", enabled=True, promotion_enabled=True)
        self.assertEqual("CANDIDATE_IDENTITY_UNCONFIRMED", reply["code"])
        self.assertIsNone(self.store.load().replacement.continuation)


if __name__ == "__main__":
    unittest.main()
