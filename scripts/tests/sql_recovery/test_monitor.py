"""Offline operator chronology, watchdog and certificate review tests."""

from dataclasses import replace
from datetime import datetime, timezone
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_authority_contract import SOURCE, TARGET, INTENT, TABLE
from scripts.sql_recovery.authority import AuthorityToken, Lease, Promotion, ReplacementHold, WriterState
from scripts.sql_recovery.incident_timeline import load_incident, project
from scripts.sql_recovery.monitor import DAY, Monitor, TLS_KEY, attr, timestamp
from scripts.sql_recovery.service import digest


PREFIX = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:"
MACHINE = PREFIX.removesuffix(":").replace(":execution:", ":stateMachine:")
OWNER = PREFIX + "owner"
INCIDENT = "a" * 64
INCIDENT_KEY = "sql-incident#" + INCIDENT
NOW = 1_800_000_000


def item(**fields):
    return {name: {"S": value} for name, value in fields.items()}


class Conflict(Exception):
    response = {"Error": {"Code": "ConditionalCheckFailedException"}}


class MissingExecution(Exception):
    response = {"Error": {"Code": "ExecutionDoesNotExist"}}


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.db = Mock()
        self.now = NOW
        self.rows = {}
        self.db.get_item.side_effect = lambda **arguments: {"Item": self.rows.get(attr(arguments["Key"], "writer_key"), {})}
        self.db.query.return_value = {"Items": []}
        self.db.transact_write_items.side_effect = lambda **arguments: self.transaction(arguments["TransactItems"])
        self.db.put_item.side_effect = lambda **arguments: self.put(arguments["Item"])
        self.writer = WriterState(1, SOURCE, generation=2, authority_version=3)
        self.store = SimpleNamespace(client=self.db, table_arn=TABLE, load=Mock(return_value=self.writer),
                                     load_lifecycle=Mock(return_value=None))
        self.states = Mock()
        self.states.describe_execution.return_value = {
            "executionArn": OWNER, "stateMachineArn": MACHINE, "status": "TIMED_OUT",
            "stopDate": datetime.fromtimestamp(NOW - 2000, timezone.utc),
            "input": json.dumps({"source": "demo.sql-recovery", "detail": {"incidentId": INCIDENT}}),
        }
        self.monitor = Monitor(self.store, self.states, PREFIX, lambda: self.now)

    def put(self, row):
        name = attr(row, "writer_key")
        if name != TLS_KEY and name in self.rows:
            raise Conflict()
        self.rows[name] = row

    def transaction(self, requests):
        for request in requests:
            if "Put" in request:
                self.put(request["Put"]["Item"])
            if "Update" in request:
                change = request["Update"]
                self.rows[attr(change["Key"], "writer_key")].update(
                    incident_status=change["ExpressionAttributeValues"][":interrupted"],
                    notification_ref=change["ExpressionAttributeValues"][":ref"],
                )

    def incident(self, status="inProgress", notice=None):
        self.rows[INCIDENT_KEY] = item(writer_key=INCIDENT_KEY, incident_id=INCIDENT, incident_status=status,
                                     execution_id=OWNER, opened_at=timestamp(NOW - 10000),
                                     **({"notification_state": notice} if notice else {}))

    def certificate(self, days):
        return {"certificate": {"notAfter": timestamp(self.now + days * DAY), "sha256": "b" * 64}}

    def test_timed_out_execution_closes_the_original_incident_and_issues_one_notice(self):
        self.incident()
        self.db.query.return_value = {"Items": [item(writer_key=INCIDENT_KEY)]}
        notice = self.monitor.review()
        self.assertEqual(("INCIDENT_EXECUTION_INTERRUPTED", INCIDENT), (notice["code"], notice["correlation"]))
        self.assertEqual("interrupted", attr(self.rows[INCIDENT_KEY], "incident_status"))
        self.assertEqual("reserved", attr(self.rows[notice["noticeKey"]], "notification_state"))
        self.assertIsNone(self.monitor.review())
        self.states.describe_execution.assert_called_once_with(executionArn=OWNER)
        self.assertEqual("incident-status", self.db.query.call_args.kwargs["IndexName"])
        self.assertTrue(self.db.get_item.call_args.kwargs["ConsistentRead"])

    def test_running_overdue_incident_stays_open_and_deduplicates(self):
        self.incident()
        self.states.describe_execution.return_value["status"] = "RUNNING"
        self.db.query.return_value = {"Items": [item(writer_key=INCIDENT_KEY)]}
        self.assertEqual("INCIDENT_EXECUTION_OVER_BUDGET", self.monitor.review()["code"])
        self.assertEqual("inProgress", attr(self.rows[INCIDENT_KEY], "incident_status"))
        self.assertIsNone(self.monitor.review())
        self.db.transact_write_items.assert_not_called()

    def test_missing_execution_never_closes_a_stale_claim(self):
        self.incident()
        self.db.query.return_value = {"Items": [item(writer_key=INCIDENT_KEY)]}
        self.states.describe_execution.side_effect = MissingExecution()
        self.assertEqual("INCIDENT_EXECUTION_NOT_VERIFIABLE", self.monitor.review()["code"])
        self.assertIsNone(self.monitor.review())
        self.assertEqual("inProgress", attr(self.rows[INCIDENT_KEY], "incident_status"))
        self.db.transact_write_items.assert_not_called()

    def test_uncertain_reservation_cannot_authorize_duplicate_publication(self):
        self.incident()
        self.db.query.return_value = {"Items": [item(writer_key=INCIDENT_KEY)]}

        def lose(**arguments):
            self.transaction(arguments["TransactItems"])
            raise TimeoutError("lost DynamoDB reply")

        self.db.transact_write_items.side_effect = lose
        with self.assertRaises(TimeoutError):
            self.monitor.review()
        self.assertIsNone(self.monitor.review())
        self.db.transact_write_items.assert_called_once()

    def test_expired_effect_and_incomplete_promotion_are_visible_without_mutating_writer(self):
        self.incident("recoveryIncomplete", "accepted")
        lease = Lease(AuthorityToken(OWNER, 3), NOW - 1)
        self.store.load.return_value = replace(self.writer, lease=lease, pending=INTENT)
        self.assertIsNone(self.monitor.review())
        self.incident("recoveryIncomplete")
        self.assertEqual("WRITER_EFFECT_UNRECONCILED", self.monitor.review()["code"])
        self.assertIsNone(self.monitor.review())
        promotion = Promotion(SOURCE, 2, TARGET, "verify-ecs", "{}")
        hold = ReplacementHold(INCIDENT, "attempt", "x", "{}", promotion=promotion)
        self.store.load.return_value = replace(self.writer, lease=lease, replacement=hold)
        self.assertEqual("WRITER_PROMOTION_UNFINISHED", self.monitor.review()["code"])
        self.db.transact_write_items.assert_not_called()

    def test_a_producer_left_paused_by_an_ended_maintenance_is_reported_once(self):
        from scripts.sql_recovery.authority import EffectIntent, EffectReceipt, EffectResult

        pause = EffectIntent(1, "pause-sql-backups", SOURCE, 2, "c" * 64)
        lease = Lease(AuthorityToken(PREFIX + "renew", 3), NOW - 1)
        self.store.load.return_value = replace(self.writer, lease=lease, last_effect=EffectReceipt(
            3, pause, EffectResult.APPLIED, None, "d" * 64))
        self.states.describe_execution.return_value = {"executionArn": PREFIX + "renew", "stateMachineArn": MACHINE,
                                                       "status": "SUCCEEDED", "input": "{}"}
        notice = self.monitor.review()
        self.assertEqual(("SQL_BACKUPS_PAUSED", PREFIX + "renew"), (notice["code"], notice["correlation"]))
        self.assertIsNone(self.monitor.review())
        # A resumed producer, or a lease that is still live, needs no notice.
        resume = EffectIntent(2, "resume-sql-backups", SOURCE, 2, "e" * 64)
        self.store.load.return_value = replace(self.writer, lease=Lease(AuthorityToken(PREFIX + "next", 4), NOW - 1),
                                               authority_version=4, last_effect=EffectReceipt(
                                                   4, resume, EffectResult.APPLIED, None, "f" * 64))
        self.assertIsNone(self.monitor.review())

    def test_retirement_is_reported_once_after_its_budget(self):
        self.store.load_lifecycle.return_value = {"status": "retiring", "reservedAtEpoch": NOW - 10000,
                                                  "query": {"requestId": "retire-dev"}}
        self.assertEqual("WRITER_RETIREMENT_UNFINISHED", self.monitor.review()["code"])
        self.assertIsNone(self.monitor.review())

    def test_due_renewal_is_requested_and_alerts_only_when_overdue(self):
        observer = Mock(return_value=self.certificate(20))
        report = self.monitor.tls(observer, 30, 7)
        self.assertEqual(("due", "renewWriterTls", "TLS_RENEWAL_DUE"),
                         (report["status"], report["requestedOperation"], report["code"]))
        self.assertNotIn("notice", report)
        self.assertNotIn("sha256", json.dumps(report))
        self.assertEqual({"status": "duplicate"}, self.monitor.tls(observer, 30, 7))
        observer.assert_called_once_with(SOURCE)
        transaction = self.db.transact_write_items.call_args_list[0].kwargs["TransactItems"]
        self.assertEqual({"S": "sql-primary"}, transaction[0]["ConditionCheck"]["Key"]["writer_key"])
        self.assertEqual({"S": TLS_KEY}, transaction[1]["Put"]["Item"]["writer_key"])
        # A due certificate is renewed by the schedule; only the observation is written, no notice.
        self.db.transact_write_items.assert_called_once()

    def test_a_renewal_still_due_near_expiry_alerts_as_overdue(self):
        report = self.monitor.tls(lambda _: self.certificate(6), 30, 7)
        self.assertEqual(("due", "TLS_RENEWAL_OVERDUE", "TLS_RENEWAL_OVERDUE"),
                         (report["status"], report["code"], report["notice"]["code"]))

    def test_active_incident_defers_renewal_and_alerts_only_when_near_expiry(self):
        self.incident()
        detector = {"incident": {"writerGeneration": 2, "authorityVersion": 3, "incidentId": INCIDENT,
                                 "detectedAt": timestamp(NOW - 60)}}
        self.rows["sql-primary-detector"] = item(state=json.dumps(detector))
        deferred = self.monitor.tls(lambda _: self.certificate(20), 30, 7)
        self.assertEqual("deferred", deferred["status"])
        self.assertNotIn("notice", deferred)
        self.now += DAY
        self.store.load.return_value = replace(self.writer, lease=Lease(AuthorityToken(OWNER, 3), self.now + 20))
        urgent = self.monitor.tls(lambda _: self.certificate(6), 30, 7)
        self.assertEqual("deferred", urgent["status"])
        self.assertEqual("TLS_RENEWAL_DEFERRED_PROTECTED_WORK", urgent["notice"]["code"])

    def test_unconfirmed_expiry_is_reported_without_reusing_an_older_leaf_as_current(self):
        self.monitor.tls(lambda _: self.certificate(44), 30, 7)
        self.now += DAY
        result = self.monitor.tls(lambda _: None, 30, 7)
        self.assertEqual("unknown", result["status"])
        self.assertNotIn("notAfter", result)
        self.assertEqual("TLS_EXPIRY_UNCONFIRMED", result["notice"]["code"])
        self.assertIsNotNone(json.loads(attr(self.rows[TLS_KEY], "last_certificate")))

    def test_writer_change_discards_observation_during_reconfiguration(self):
        self.store.load.side_effect = [self.writer, replace(self.writer, writer=TARGET, generation=3)]
        self.assertEqual({"status": "writerChanged"}, self.monitor.tls(lambda _: self.certificate(0), 30, 7))
        self.db.transact_write_items.assert_not_called()

    def test_uncommissioned_lab_skips_host_and_expired_leaf_is_an_explicit_failure(self):
        observer = Mock(return_value=self.certificate(-1))
        self.store.load.return_value = None
        self.assertEqual({"status": "inactive"}, self.monitor.tls(observer, 30, 7))
        observer.assert_not_called()
        self.store.load.return_value = self.writer
        report = self.monitor.tls(observer, 30, 7)
        self.assertEqual("expired", report["status"])
        self.assertEqual("TLS_CERTIFICATE_EXPIRED", report["notice"]["code"])


class TimelineTests(unittest.TestCase):
    def test_projects_verified_timestamps_and_only_safe_fields(self):
        attempt = "delegated-attempt"
        terminal = item(incident_id=INCIDENT, execution_id=OWNER, incident_status="recovered",
                        first_observed_at=timestamp(NOW), detected_at=timestamp(NOW + 60),
                        opened_at=timestamp(NOW + 62), diagnosed_at=timestamp(NOW + 72), completed_at=timestamp(NOW + 300),
                        diagnosis=json.dumps({"classification": "instanceTerminated", "strategy": "evaluateReplacement",
                                              "rawResponse": "fixture-credential"}),
                        promotion=json.dumps({"receipt": {"evidence": {"fencedAtEpoch": NOW + 98,
                            "ecsFinalAtEpoch": NOW + 286, "output": "fixture-credential"}}}),
                        replacement=json.dumps({"attemptId": attempt, "recoveryPoint": {"kind": "EBS_SNAPSHOT",
                            "capturedAt": timestamp(NOW - 250), "ageSecondsAtSelection": 324}}))
        history = [
            {"timestamp": timestamp(NOW + 64), "type": "TaskStateEntered",
             "stateEnteredEventDetails": {"name": "Diagnose incident", "input": "fixture-credential"}},
            {"timestamp": timestamp(NOW + 74), "type": "TaskStateEntered",
             "stateEnteredEventDetails": {"name": "Reserve SQL replacement"}},
        ]
        evidence = {"action": "launch-sql-instance", "effectSha256": "e" * 64, "result": "fixture-credential"}
        receipt = {"request": {"incidentId": INCIDENT, "operation": "prepare_sql_instance", "attemptId": attempt},
                   "dispatches": {"launch-sql-instance": {"requestedAt": NOW + 78, "effectSha256": "e" * 64,
                                                        "params": {"raw": "fixture-credential"}}},
                   "observations": {"launch-sql-instance": {**evidence, "evidenceSha256": digest(evidence)}}}
        timeline = project(terminal, history, {"prepare_sql_instance": receipt})
        self.assertEqual({"detection": 60, "diagnosis": 8, "repairThroughClosure": 226,
                          "repairThroughFunctionalVerification": 212, "incidentThroughFunctionalVerification": 226},
                         timeline["durationSeconds"])
        self.assertEqual(324, timeline["recoveryPoint"]["ageSecondsAtSelection"])
        self.assertNotIn("fixture-credential", json.dumps(timeline))
        self.assertNotIn("continuation", timeline)
        continued = {**terminal, "continuation_execution": {"S": PREFIX + "continue"}, "continuations": {"N": "1"}}
        self.assertEqual({"executionId": PREFIX + "continue", "count": 1},
                         project(continued, history, {"prepare_sql_instance": receipt})["continuation"])
        with self.assertRaisesRegex(ValueError, "outside incident scope"):
            project(terminal, history, {"recover_database": receipt})

    def test_loader_uses_exact_incident_and_excludes_execution_data(self):
        aws = Mock(side_effect=[{"Item": item(incident_id=INCIDENT, execution_id=OWNER, incident_status="interrupted")},
                                {"events": []}, {}])
        report = load_incident(aws, "111122223333", "us-east-1", INCIDENT)
        self.assertEqual("interrupted", report["status"])
        self.assertEqual(("stepfunctions", "get-execution-history", "--execution-arn", OWNER, "--no-include-execution-data"),
                         aws.call_args_list[1].args)

    def test_incomplete_promotion_uses_only_the_matching_protected_work(self):
        journal = item(incident_id=INCIDENT, execution_id=OWNER, incident_status="promotionIncomplete")
        state = {"lease": {"token": {"execution_id": OWNER}}, "pending": {"action": "connect-sql-runtime"},
                 "replacement": {"incident_id": INCIDENT, "attempt_id": "candidate",
                                 "plan": json.dumps({"kind": "EBS_SNAPSHOT", "deadline": NOW, "recovery_at": NOW - 2000}),
                                 "promotion": {"step": "connect-sql-runtime",
                                               "evidence": json.dumps({"fencedAtEpoch": NOW - 5,
                                                                       "raw": "fixture-credential"})}}}
        aws = Mock(side_effect=[{"Item": journal}, {"events": []}, {"Item": item(state=json.dumps(state))},
                                {}, {}, {}, {}])
        report = load_incident(aws, "111122223333", "us-east-1", INCIDENT)
        self.assertEqual({"pendingEffect": "connect-sql-runtime", "promotionStep": "connect-sql-runtime"},
                         report["protectedWork"])
        self.assertEqual(500, report["recoveryPoint"]["ageSecondsAtSelection"])
        self.assertEqual(["fencingVerified"], [row["event"] for row in report["timeline"]])
        self.assertNotIn("fixture-credential", json.dumps(report))
