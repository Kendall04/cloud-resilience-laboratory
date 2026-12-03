"""Execute the Terraform ASL template offline with deterministic service doubles."""
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
BINDINGS = {
    "account": "111122223333",
    "region": "us-east-1",
    "table_name": "demo-dev-data-sql-writer-authority",
    "function_arn": "arn:aws:lambda:us-east-1:111122223333:function:demo-dev-sql-incident-detector",
    "document_name": "demo-dev-sql-host-observation",
    "document_version": "2",
    "alerts_topic_arn": "arn:aws:sns:us-east-1:111122223333:demo-dev-shared-alerts",
    "service_recovery_arn": "arn:aws:lambda:us-east-1:111122223333:function:demo-dev-sql-service-recovery",
    "service_recovery_enabled": "false",
    "ec2_observation_enabled": "false",
    "guest_reboot_enabled": "false",
    "replacement_enabled": "false",
    "promotion_enabled": "false",
    "lifecycle_enabled": "false",
    "monitor_enabled": "false",
}
TEMPLATE = ROOT / "terraform/infra/security/sql-incident-coordinator.asl.json.tftpl"
ASL = json.loads(re.sub(r"\$\{(\w+)\}", lambda m: BINDINGS[m[1]], TEMPLATE.read_text()))
INCIDENT = "a" * 64
INSTANCE = "i-0123456789abcdef0"
COMMAND = "01234567-89ab-4def-8123-0123456789ab"
NOW = "2026-11-27T13:00:00Z"
EVENT = {
    "version": "0", "id": "event-1", "time": NOW, "source": "demo.sql-recovery",
    "detail-type": "SQL Writer Incident", "account": BINDINGS["account"], "region": BINDINGS["region"],
    "detail": {"schema": "sql-writer-incident.v2", "environment": "dev", "incidentId": INCIDENT,
               "firstObservedAt": "2026-11-27T12:59:00Z", "detectedAt": NOW,
               "writerGeneration": 2, "authorityVersion": 4,
               "writer": {"instanceId": INSTANCE, "rootVolumeId": "vol-0123456789abcdef0",
                          "availabilityZone": "us-east-1a", "provisioningId": "bootstrap-primary",
                          "dataVolumeId": "vol-2123456789abcdef0"}},
}
ABSENT = object()


class TaskError(Exception):
    pass


class Workflow:
    """Interpret the JSONPath states used by this definition. Unknown constructs fail the test."""

    def __init__(self, services, execution="receipt-1", *, recovery=False, ec2=False, reboot=False,
                 replacement=False, promotion=False, lifecycle=False, monitor=False):
        self.services = services
        self.execution = execution
        self.waits = []
        self.transitions = []
        self.definition = deepcopy(ASL)
        self.definition["States"]["Initialize incident"]["Parameters"].update(
            serviceRecoveryEnabled=recovery, ec2ObservationEnabled=ec2, guestRebootEnabled=reboot,
            replacementEnabled=replacement, promotionEnabled=promotion)
        self.definition["States"]["Initialize lifecycle request"]["Parameters"]["enabled"] = lifecycle
        self.definition["States"]["Initialize coordinator monitoring"]["Parameters"]["enabled"] = monitor

    def path(self, path, data):
        node = self.context if path.startswith("$$") else data
        for key in re.findall(r"\.([\w-]+)|\[(\d+)\]", path):
            try:
                node = node[key[0]] if key[0] else node[int(key[1])]
            except (KeyError, IndexError, TypeError):
                return ABSENT
        return node

    def render(self, obj, data):
        if isinstance(obj, list):
            return [self.render(item, data) for item in obj]
        if not isinstance(obj, dict):
            return obj
        fields = {}
        for key, value in obj.items():
            if not key.endswith(".$"):
                fields[key] = self.render(value, data)
                continue
            expr = re.fullmatch(r"States\.(\w+)\((.*)\)", value)
            if expr:
                parts = re.split(r", *(?=[\d$])", expr[2])
                args = [self.path(part, data) if part.startswith("$") else
                        int(part) if part.isdigit() else part[1:-1] for part in parts]
                self.check_paths(args, value)
                functions = {"Array": lambda *items: list(items), "Format": lambda pattern, *items: pattern.format(*items),
                             "MathAdd": lambda a, b: a + b, "JsonToString": json.dumps}
                resolved = functions[expr[1]](*args)
            else:
                resolved = self.path(value, data)
                self.check_paths([resolved], value)
            fields[key[:-2]] = resolved
        return fields

    @staticmethod
    def check_paths(values, expression):
        if any(value is ABSENT for value in values):
            raise AssertionError(f"Missing Parameters input: {expression}")

    def matches(self, rule, data):
        if "And" in rule:
            return all(self.matches(r, data) for r in rule["And"])
        if "Or" in rule:
            return any(self.matches(r, data) for r in rule["Or"])
        if "Not" in rule:
            return not self.matches(rule["Not"], data)
        node = self.path(rule["Variable"], data)
        name, value = next((k, v) for k, v in rule.items() if k not in {"Variable", "Next"})
        if name == "IsPresent":
            return (node is not ABSENT) == value
        if name == "IsString":
            return isinstance(node, str) == value
        if name == "IsTimestamp":
            try:
                return bool(datetime.fromisoformat(node).tzinfo) == value
            except (TypeError, ValueError):
                return not value
        if node is ABSENT:
            raise AssertionError(f"Unguarded Choice path: {rule['Variable']}")
        if name.endswith("Path"):
            value, name = self.path(value, data), name[:-4]
        if name == "TimestampLessThan":
            return datetime.fromisoformat(node) < datetime.fromisoformat(value)
        return {"StringEquals": lambda: isinstance(node, str) and node == value,
                "BooleanEquals": lambda: node is value, "NumericEquals": lambda: node == value,
                "NumericGreaterThan": lambda: node > value, "NumericLessThan": lambda: node < value,
                "NumericLessThanEquals": lambda: node <= value}[name]()

    @staticmethod
    def handles(handler, error):
        return "States.ALL" in handler["ErrorEquals"] or str(error) in handler["ErrorEquals"]

    @staticmethod
    def result(data, result_path, result):
        if result_path == "$":
            return result
        if result_path is not None:
            assert re.fullmatch(r"\$\.\w+", result_path)
            data[result_path[2:]] = result
        return data

    def run(self, event=EVENT):
        data, name, retries = deepcopy(event), self.definition["StartAt"], {}
        self.context = {"Execution": {"Id": self.execution, "StartTime": NOW}, "State": {"EnteredTime": NOW}}
        # The lifecycle loop alone may take five transitions per readback, 150 times.
        for _ in range(1000):
            self.transitions.append(name)
            state = self.definition["States"][name]
            kind = state["Type"]
            if kind == "Choice":
                name = next((rule["Next"] for rule in state["Choices"] if self.matches(rule, data)), state["Default"])
                continue
            if kind == "Wait":
                self.waits.append(state["Seconds"])
            elif kind == "Succeed":
                return "succeeded", data
            elif kind == "Fail":
                return state["Error"], data
            elif kind in {"Task", "Pass"}:
                state_input = self.path(state["InputPath"], data) if "InputPath" in state else data
                result = (self.render(state["Parameters"], state_input) if "Parameters" in state else
                          deepcopy(state.get("Result", state_input)))
                if kind == "Task":
                    try:
                        result = self.services.call(state["Resource"].split(":::", 1)[1], result)
                    except TaskError as error:
                        retry = next((h for h in state.get("Retry", []) if self.handles(h, error)), None)
                        if retry and retries.get(name, 0) < retry["MaxAttempts"]:
                            retries[name] = retries.get(name, 0) + 1
                            continue
                        retries.pop(name, None)
                        name = next(h["Next"] for h in state["Catch"] if self.handles(h, error))
                        continue
                    if "ResultSelector" in state:
                        result = self.render(state["ResultSelector"], result)
                retries.pop(name, None)
                data = self.result(data, state.get("ResultPath", "$"), result)
            else:
                raise AssertionError(f"Unsupported state type {kind}")
            if state.get("End"):
                return "succeeded", data
            name = state["Next"]
        raise AssertionError("The workflow exceeded its transition budget")


class Services:
    def __init__(self, assess=("transientResolved", "noAction", "resolved")):
        self.rows = {}
        self.calls = []
        self.assess = assess
        self.reject = None
        self.change_writer = False
        self.ssm_connected = True
        self.ssm_target = INSTANCE
        self.skip_host = False
        self.host_deadline = "2026-11-27T13:03:15Z"
        self.polls = ["Success"]
        self.fail = {}
        self.lose = {}
        self.messages = []
        self.recovery = ["pending", "recovered"]
        self.instance_recovery = ["waitingNative", "recovered"]
        self.replacement = []
        self.promotion = []

    def call(self, action, args):
        self.calls.append((action, deepcopy(args)))
        if self.fail.get(action, 0):
            self.fail[action] -= 1
            raise TaskError("States.Timeout")
        output = self.apply(action, args)
        if self.lose.get(action, 0):
            self.lose[action] -= 1
            raise TaskError("States.Timeout")
        return output

    def apply(self, action, args):
        if action.startswith("dynamodb:"):
            return self.journal(action, args)
        if action == "lambda:invoke":
            if args["FunctionName"] == BINDINGS["service_recovery_arn"]:
                operation = args["Payload"]["operation"]
                if operation == "runPromotion":
                    status, code, extra = self.promotion.pop(0) if len(self.promotion) > 1 else self.promotion[0]
                    if status == "lost":
                        raise TaskError("States.Timeout")
                    return {"Payload": {"schema": "sql-replacement.v1", "incidentId": INCIDENT, "status": status,
                                        "code": code, **extra}}
                if operation in {"openReplacement", "runReplacement"}:
                    payload = args["Payload"]
                    status, code, extra = self.replacement.pop(0) if len(self.replacement) > 1 else self.replacement[0]
                    if status == "lost":
                        raise TaskError("States.Timeout")
                    return {"Payload": {"schema": "sql-replacement.v1", "incidentId": INCIDENT, "status": status,
                                        "code": code, "operation": payload.get("adapterOperation"), **extra}}
                instance = operation in {"waitForNativeEc2", "rebootSqlGuest", "reconcileSqlGuest"}
                outcomes = self.instance_recovery if instance else self.recovery
                status = outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
                if status == "response-lost":
                    raise TaskError("States.Timeout")
                schema = "sql-instance-recovery.v1" if instance else "sql-service-recovery.v1"
                return {"Payload": {"schema": schema, "incidentId": INCIDENT,
                                    "status": status, "reason": "test-observation", "commandId": COMMAND}}
            return {"Payload": self.diagnosis(args["Payload"])}
        if action == "aws-sdk:ssm:getConnectionStatus":
            return {"Status": "connected" if self.ssm_connected else "notconnected", "Target": self.ssm_target}
        if action == "aws-sdk:ssm:sendCommand":
            return {"Command": {"CommandId": COMMAND}}
        if action == "aws-sdk:ssm:getCommandInvocation":
            status = self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
            if status == "not-visible":
                raise TaskError("Ssm.InvocationDoesNotExistException")
            return {"Status": status, "CommandId": args["CommandId"], "InstanceId": args["InstanceId"]}
        if action == "sns:publish":
            self.messages.append(args["Message"])
            return {"MessageId": "message-1"}
        raise AssertionError(f"Unexpected integration {action}")

    def journal(self, action, args):
        key = args.get("Key", args.get("Item"))["writer_key"]["S"]
        row = self.rows.get(key)
        conflict = TaskError("DynamoDB.ConditionalCheckFailedException")
        if action == "dynamodb:putItem":
            assert args["ConditionExpression"] == "attribute_not_exists(writer_key)"
            if row:
                raise conflict
            self.rows[key] = deepcopy(args["Item"])
        elif action == "dynamodb:getItem":
            assert args["ConsistentRead"] is True
            return {"Item": deepcopy(row)} if row else {}
        else:
            values = args["ExpressionAttributeValues"]
            condition = args["ConditionExpression"]
            if row["execution_id"] != values[":owner"]:
                raise conflict
            if condition.endswith("incident_status = :running") and row["incident_status"] != values[":running"]:
                raise conflict
            if condition.endswith("notification_state = :pending") and (
                row["notification_state"] != values[":pending"] or row["incident_status"] != values[":status"]
            ):
                raise conflict
            if condition.endswith("notification_state IN (:reserved, :result)") and row["notification_state"] not in (
                values[":reserved"], values[":result"]
            ):
                raise conflict
            assert condition in {
                "execution_id = :owner AND incident_status = :running",
                "execution_id = :owner AND incident_status = :status AND notification_state = :pending",
                "execution_id = :owner AND notification_state IN (:reserved, :result)",
            }
            for assignment in args["UpdateExpression"].removeprefix("SET ").split(", "):
                field, value = assignment.split(" = ")
                row[field] = values[value]
        return {}

    def diagnosis(self, payload):
        operation, attempt = payload["operation"], payload["attempt"]
        result = {"schema": "sql-incident-diagnosis.v2", "incidentId": INCIDENT, "attempt": attempt,
                  "writer": EVENT["detail"]["writer"], "writerGeneration": 2, "authorityVersion": 4,
                  "mutationAuthorized": False, "blockers": [], "classification": "unknown", "strategy": "reviewEvidence"}
        if self.reject or (operation == "diagnoseSqlIncident" and self.change_writer):
            return dict(result, disposition="rejected", blockers=[self.reject or "writer-or-authority-changed"])
        if operation == "admitSqlIncident":
            command = None if self.skip_host else {"instanceId": INSTANCE, "comment": f"sql-diagnosis:{INCIDENT}:{attempt}"}
            return dict(result, disposition="collectEvidence", hostCommand=command,
                        hostDispatchBefore=self.host_deadline)
        if self.assess == "retry":
            return dict(result, disposition="retry", retryAfterSeconds=30 if attempt == 1 else 60) if attempt < 3 else dict(
                result, disposition="escalate", blockers=["diagnosis-retry-budget-exhausted"])
        classification, strategy, disposition = self.assess
        return dict(result, classification=classification, strategy=strategy, disposition=disposition)

    def row(self):
        return {name: value["S"] for name, value in self.rows["sql-incident#" + INCIDENT].items()}

    def payloads(self, operation):
        return [args["Payload"] for action, args in self.calls if action == "lambda:invoke"
                and args["Payload"]["operation"] == operation]


class CoordinatorTests(unittest.TestCase):
    def test_operator_lifecycle_is_inhibited_by_default_and_lost_start_goes_to_poll(self):
        query = {"operation": "initializeWriter", "requestId": "lab"}
        commands = []

        class Gateway:
            def call(self, action, args):
                self_test.assertEqual("lambda:invoke", action)
                payload = args["Payload"]
                self_test.assertEqual(query, payload["input"])
                commands.append(payload["command"])
                if len(commands) == 1:
                    raise TaskError("States.Timeout")
                return {"Payload": {"status": "BLOCKED", "code": "INITIAL_BOOTSTRAP_UNAVAILABLE"}}

        self_test = self
        _, inhibited = Workflow(Gateway()).run(query)
        self.assertEqual("LIFECYCLE_DISABLED", inhibited["code"])
        self.assertEqual([], commands)
        _, blocked = Workflow(Gateway(), lifecycle=True).run(query)
        self.assertEqual("INITIAL_BOOTSTRAP_UNAVAILABLE", blocked["code"])
        self.assertEqual(["START", "POLL"], commands)

    def test_retirement_readback_budget_never_restarts_an_uncertain_dispatch(self):
        commands = []

        class Gateway:
            def call(self, action, args):
                commands.append(args["Payload"]["command"])
                return {"Payload": {"status": "UNKNOWN", "nextCommand": "POLL"}}

        _, final = Workflow(Gateway(), lifecycle=True).run({"operation": "retireWriter", "requestId": "tear-down"})
        self.assertEqual({"status": "UNKNOWN", "code": "LIFECYCLE_RECONCILIATION_REQUIRED"}, final)
        # About 30 minutes: a first writer launches, provisions TLS and starts backups within one execution.
        self.assertEqual(["START"] + ["POLL"] * 149, commands)

    def test_scheduled_renewal_follows_the_writer_lease_through_the_lifecycle_gateway(self):
        calls, replies = [], iter([{"status": "UNKNOWN", "nextCommand": "POLL"},
                                   {"status": "IN_PROGRESS", "nextCommand": "START"},
                                   {"status": "RENEWED", "code": "TLS_RENEWED"}])

        class Gateway:
            def call(self, action, args):
                calls.append(args["Payload"])
                return {"Payload": next(replies)}

        scheduled = {"operation": "renewWriterTls", "scheduledAt": NOW}
        _, final = Workflow(Gateway(), lifecycle=True).run(scheduled)
        self.assertEqual({"status": "RENEWED", "code": "TLS_RENEWED"}, final)
        self.assertEqual([("runSqlLifecycle", scheduled, "START"), ("runSqlLifecycle", scheduled, "POLL"),
                          ("runSqlLifecycle", scheduled, "START")],
                         [(call["operation"], call["input"], call["command"]) for call in calls])

    def test_operator_continuation_runs_only_through_the_lifecycle_gateway(self):
        calls = []

        class Gateway:
            def call(self, action, args):
                calls.append((action, args["Payload"]))
                return {"Payload": {"status": "BLOCKED", "code": "INCIDENT_EXECUTION_NOT_TERMINAL"}}

        request = {"operation": "continueIncident", "incidentId": INCIDENT}
        _, inhibited = Workflow(Gateway()).run(request)
        self.assertEqual("LIFECYCLE_DISABLED", inhibited["code"])
        _, final = Workflow(Gateway(), lifecycle=True).run(request)
        self.assertEqual("INCIDENT_EXECUTION_NOT_TERMINAL", final["code"])
        # No journal claim, SNS publication or incident state runs in the workflow itself.
        self.assertEqual([("lambda:invoke", {"operation": "runSqlLifecycle", "input": request, "command": "START",
                                              "execution": calls[0][1]["execution"]})], calls)

    def test_promotion_journals_recovered_only_after_functional_proof_and_polls_after_loss(self):
        services = Services(("instanceTerminated", "evaluateReplacement", "escalate"))
        services.replacement = [("READY", "RESERVATION_CONFIRMED", {}),
                                ("SUCCEEDED", "SQL_INSTANCE_PREPARED", {}),
                                ("SUCCEEDED", "VOLUME_MOUNTED", {}),
                                ("SUCCEEDED", "TLS_INSTALLED", {}),
                                ("CANDIDATE_READY", "CANDIDATE_AWAITING_PROMOTION", {"continuation": {"candidate": "c"}})]
        services.promotion = [("lost", "", {}),
                              ("IN_PROGRESS", "VERIFY_ECS", {"nextCommand": "POLL"}),
                              ("PROMOTED", "WRITER_PROMOTION_VERIFIED", {"receipt": {"generation": 3}})]
        workflow = Workflow(services, replacement=True, promotion=True)
        self.assertEqual("succeeded", workflow.run()[0])
        calls = [args["Payload"]["command"] for action, args in services.calls
                 if action == "lambda:invoke" and args["Payload"]["operation"] == "runPromotion"]
        self.assertEqual(["START", "POLL", "POLL"], calls)
        row = services.rows["sql-incident#" + INCIDENT]
        self.assertEqual("recovered", row["incident_status"]["S"])
        self.assertEqual(3, json.loads(row["promotion"]["S"])["receipt"]["generation"])
        self.assertEqual({"candidate": "c"}, json.loads(row["replacement"]["S"])["continuation"])

    def test_replacement_polls_after_lost_start_and_journals_isolated_candidate(self):
        services = Services(("instanceTerminated", "evaluateReplacement", "escalate"))
        services.replacement = [
            ("READY", "RESERVATION_CONFIRMED", {}), ("lost", "", {}),
            ("SUCCEEDED", "SQL_INSTANCE_PREPARED", {}),
            ("IN_PROGRESS", "ORIGINAL_ATTACHMENT_VERIFIED", {"nextCommand": "START"}),
            ("SUCCEEDED", "VOLUME_MOUNTED", {}),
            ("SUCCEEDED", "TLS_INSTALLED", {}),
            ("CANDIDATE_READY", "CANDIDATE_AWAITING_PROMOTION", {"continuation": {"candidate": "sample"}}),
        ]
        workflow = Workflow(services, replacement=True)
        self.assertEqual("succeeded", workflow.run()[0])
        calls = [args["Payload"] for name, args in services.calls
                 if name == "lambda:invoke" and args["Payload"]["operation"] == "runReplacement"]
        self.assertEqual([("prepare_sql_instance", "START"), ("prepare_sql_instance", "POLL"),
                          ("prepare_recovery_volume", "START"), ("prepare_recovery_volume", "START"),
                          ("provision_sql_tls", "START"),
                          ("recover_database", "START")],
                         [(call["adapterOperation"], call["command"]) for call in calls])
        row = services.rows["sql-incident#" + INCIDENT]
        self.assertEqual("candidateAwaitingPromotion", row["incident_status"]["S"])
        self.assertEqual({"candidate": "sample"}, json.loads(row["replacement"]["S"])["continuation"])
        self.assertEqual(1, len(services.messages))

    def test_replacement_poll_is_bounded_and_notifies_only_once(self):
        services = Services(("possibleAvailabilityZoneImpact", "investigateAvailabilityZone", "escalate"))
        services.replacement = [("READY", "RESERVATION_CONFIRMED", {}),
                                ("UNKNOWN", "AWAITING_READBACK", {"nextCommand": "POLL"})]
        workflow = Workflow(services, replacement=True)
        self.assertEqual("succeeded", workflow.run()[0])
        self.assertEqual(36, workflow.waits.count(15))
        self.assertEqual("replacementIncomplete", services.rows["sql-incident#" + INCIDENT]["incident_status"]["S"])
        Workflow(services, execution="duplicate", replacement=True).run()
        self.assertEqual(1, len(services.messages))

    def test_replacement_is_off_by_default_and_partial_result_never_recovers_writer(self):
        classification = ("instanceTerminated", "evaluateReplacement", "escalate")
        disabled = Services(classification)
        Workflow(disabled).run()
        self.assertEqual("recoveryDisabled", disabled.rows["sql-incident#" + INCIDENT]["incident_status"]["S"])
        partial = Services(classification)
        partial.replacement = [("READY", "RESERVATION_CONFIRMED", {}),
                               ("SUCCEEDED", "SQL_INSTANCE_PREPARED", {}),
                               ("SUCCEEDED", "VOLUME_MOUNTED", {}),
                               ("BLOCKED", "CANDIDATE_AWAITING_TLS", {})]
        Workflow(partial, replacement=True).run()
        row = partial.rows["sql-incident#" + INCIDENT]
        self.assertEqual("replacementBlocked", row["incident_status"]["S"])
        self.assertEqual("CANDIDATE_AWAITING_TLS", json.loads(row["outcome"]["S"])["reason"])

    def test_definition_is_connected_and_has_only_observation_and_journal_integrations(self):
        states = ASL["States"]
        edges = lambda s: ([s["Next"]] if "Next" in s else []) + ([s["Default"]] if "Default" in s else []) + [
            rule["Next"] for rule in s.get("Choices", []) + s.get("Catch", [])]
        seen, pending = set(), [ASL["StartAt"]]
        while pending:
            name = pending.pop()
            if name not in seen:
                seen.add(name)
                pending.extend(edges(states[name]))
        self.assertEqual(seen, set(states))
        tasks = [state for state in states.values() if state["Type"] == "Task"]
        self.assertTrue(all(task["TimeoutSeconds"] < ASL["TimeoutSeconds"] and task["Catch"] for task in tasks))
        self.assertEqual({task["Resource"].split(":::", 1)[1] for task in tasks},
                         {"dynamodb:putItem", "dynamodb:getItem", "dynamodb:updateItem", "lambda:invoke",
                          "aws-sdk:ssm:getConnectionStatus", "aws-sdk:ssm:sendCommand",
                          "aws-sdk:ssm:getCommandInvocation", "sns:publish"})
        for name in ["Observe SQL host", "Notify operator", "Reserve incident notification", "Start SQL service", "Dispatch guest reboot"]:
            self.assertNotIn("Retry", states[name])

    def test_transient_and_duplicate_delivery_with_changed_event_id(self):
        services = Services()
        self.assertEqual("succeeded", Workflow(services).run()[0])
        self.assertEqual("transientResolved", services.row()["incident_status"])
        duplicate = Workflow(services, "receipt-2")
        duplicate.run(dict(EVENT, id="duplicate-event"))
        self.assertIn("Ignore duplicate", duplicate.transitions)
        self.assertEqual(1, len(services.payloads("diagnoseSqlIncident")))
        self.assertEqual([], services.messages)
        self.assertEqual("receipt-1", services.row()["execution_id"])

    def test_duplicate_cannot_take_an_in_progress_claim(self):
        services = Services()
        services.rows["sql-incident#" + INCIDENT] = {"execution_id": {"S": "first"},
                                                       "incident_status": {"S": "inProgress"}}
        duplicate = Workflow(services, "second")
        duplicate.run()
        self.assertIn("Ignore duplicate", duplicate.transitions)
        self.assertEqual([], services.payloads("diagnoseSqlIncident"))

    def test_initial_stale_event_cannot_reserve_a_fresh_delivery(self):
        services = Services()
        services.reject = "incident-expired"
        self.assertEqual("rejected", Workflow(services).run()[1]["status"])
        self.assertEqual({}, services.rows)
        services.reject = None
        Workflow(services, "receipt-2").run(dict(EVENT, id="fresh-event"))
        self.assertEqual("transientResolved", services.row()["incident_status"])

    def test_malformed_envelope_is_rejected_before_calling_services(self):
        services = Services()
        bad = deepcopy(EVENT)
        del bad["detail"]["incidentId"]
        self.assertEqual(("succeeded", {"status": "rejected"}), Workflow(services).run(bad))
        self.assertEqual([], services.calls)

    def test_authority_change_during_diagnosis_is_journaled_as_rejected(self):
        services = Services()
        services.change_writer = True
        Workflow(services).run()
        row = services.row()
        self.assertEqual("rejected", row["incident_status"])
        self.assertEqual(["writer-or-authority-changed"], json.loads(row["diagnosis"])["blockers"])
        self.assertEqual([], services.messages)

    def test_eventual_ssm_visibility_polls_with_exact_bound_document_and_evidence(self):
        services = Services()
        services.polls = ["not-visible", "InProgress", "Success"]
        result = Workflow(services)
        result.run()
        self.assertEqual([4, 4, 4], result.waits)
        send = next(args for action, args in services.calls if action.endswith("sendCommand"))
        self.assertEqual((BINDINGS["document_name"], BINDINGS["document_version"], [INSTANCE], 30),
                         (send["DocumentName"], send["DocumentVersion"], send["InstanceIds"], send["TimeoutSeconds"]))
        self.assertEqual(COMMAND, services.payloads("diagnoseSqlIncident")[0]["hostInvocation"]["CommandId"])

    def test_ssm_errors_and_lost_send_never_create_a_second_dispatch_in_attempt(self):
        for mode in ["connection", "read", "send-response", "near-expiry", "dispatch-deadline", "wrong-target"]:
            with self.subTest(mode=mode):
                services = Services(("ssmUnavailable", "investigateSsm", "escalate"))
                if mode == "connection":
                    services.fail["aws-sdk:ssm:getConnectionStatus"] = 1
                elif mode == "read":
                    services.fail["aws-sdk:ssm:getCommandInvocation"] = 1
                elif mode == "near-expiry":
                    services.skip_host = True
                elif mode == "dispatch-deadline":
                    services.host_deadline = NOW
                elif mode == "wrong-target":
                    services.ssm_target = "i-fffffffffffffffff"
                else:
                    services.lose["aws-sdk:ssm:sendCommand"] = 1
                Workflow(services).run()
                sent = [action for action, _ in services.calls if action.endswith("sendCommand")]
                self.assertEqual(1 if mode in {"read", "send-response"} else 0, len(sent))
                self.assertIsNone(services.payloads("diagnoseSqlIncident")[0]["hostInvocation"])
                self.assertEqual("escalated", services.row()["incident_status"])

    def test_retry_budget_resets_ssm_and_never_notifies_twice(self):
        services = Services("retry")
        services.polls = ["InProgress"]
        workflow = Workflow(services)
        workflow.run()
        self.assertEqual([30, 60], [delay for delay in workflow.waits if delay != 4])
        self.assertEqual(12, workflow.waits.count(4))
        self.assertEqual([1, 2, 3], [p["attempt"] for p in services.payloads("diagnoseSqlIncident")])
        self.assertTrue(all(p["event"] == EVENT for p in services.payloads("admitSqlIncident")))
        self.assertEqual("escalated", services.row()["incident_status"])
        self.assertEqual("accepted", services.row()["notification_state"])
        Workflow(services, "duplicate").run()
        self.assertEqual(1, len(services.messages))

    def test_admission_transport_exhaustion_is_persisted_and_notified(self):
        services = Services()
        services.fail["lambda:invoke"] = 3
        workflow = Workflow(services)
        workflow.run()
        self.assertEqual([30, 60], workflow.waits)
        self.assertEqual("incomplete", services.row()["incident_status"])
        self.assertEqual(1, len(services.messages))
        self.assertEqual([], services.payloads("diagnoseSqlIncident"))

    def test_lost_claim_outcome_and_sns_responses_do_not_repeat_side_effects(self):
        class OutcomeAckLost(Services):
            def call(self, action, args):
                result = super().call(action, args)
                if args.get("UpdateExpression", "").startswith("SET incident_status"):
                    raise TaskError("States.Timeout")
                return result

        services = OutcomeAckLost(("kmsDependency", "investigateKms", "escalate"))
        services.lose = {"dynamodb:putItem": 1, "sns:publish": 1}
        result = Workflow(services).run()
        self.assertEqual("IncidentNotificationUnconfirmed", result[0])
        self.assertEqual("unknown", services.row()["notification_state"])
        Workflow(services, "receipt-2").run()
        self.assertEqual(1, len(services.messages))
        self.assertEqual(1, len(services.payloads("diagnoseSqlIncident")))

    def test_lost_notification_reservation_is_visible_without_attempting_publish(self):
        class ReservationAckLost(Services):
            def call(self, action, args):
                result = super().call(action, args)
                if args.get("UpdateExpression") == "SET notification_state = :reserved":
                    raise TaskError("States.Timeout")
                return result

        services = ReservationAckLost(("kmsDependency", "investigateKms", "escalate"))
        self.assertEqual("IncidentNotificationUnconfirmed", Workflow(services).run()[0])
        self.assertEqual("reserved", services.row()["notification_state"])
        Workflow(services, "duplicate").run()
        self.assertEqual([], services.messages)

    def test_recovery_paths_only_persist_and_escalate(self):
        cases = {
            ("sqlServiceStopped", "startSqlOnExistingInstance", "recommended"): "startSqlService",
            ("ec2SystemImpaired", "waitForNativeEc2Recovery", "recommended"): "recoverExistingInstance",
            ("guestImpaired", "rebootGuest", "recommended"): "recoverExistingInstance",
            ("instanceTerminated", "evaluateReplacement", "escalate"): "evaluateSameAzReplacement",
            ("possibleAvailabilityZoneImpact", "investigateAvailabilityZone", "escalate"): "evaluateCrossAzReplacement",
        }
        for assessment, handoff in cases.items():
            with self.subTest(handoff=handoff):
                services = Services(assessment)
                Workflow(services).run()
                row = services.row()
                self.assertEqual("recoveryDisabled", row["incident_status"])
                self.assertEqual(handoff, json.loads(row["outcome"])["handoff"])
                self.assertFalse(json.loads(row["diagnosis"])["mutationAuthorized"])
                self.assertEqual(1, len(services.messages))

    def test_only_service_recovery_runs_when_enabled_and_closes_on_verified_outcome(self):
        services = Services(("sqlServiceStopped", "startSqlOnExistingInstance", "recommended"))
        workflow = Workflow(services, recovery=True)
        workflow.run()
        self.assertEqual("recovered", services.row()["incident_status"])
        self.assertEqual(COMMAND, json.loads(services.row()["recovery"])["commandId"])
        self.assertEqual(1, len(services.payloads("startSqlService")))
        self.assertEqual(1, len(services.payloads("reconcileSqlService")))
        self.assertEqual(1, len(services.messages))
        self.assertEqual("accepted", services.row()["notification_state"])

    def test_diagnosis_and_detection_times_survive_a_repair_that_cannot_be_verified(self):
        services = Services(("sqlServiceStopped", "startSqlOnExistingInstance", "recommended"))
        services.recovery = ["failed"]
        Workflow(services, recovery=True).run()
        row = services.row()
        self.assertEqual(EVENT["detail"]["firstObservedAt"], row["first_observed_at"])
        self.assertEqual(EVENT["detail"]["detectedAt"], row["detected_at"])
        self.assertEqual(NOW, row["diagnosed_at"])
        writes = [args["UpdateExpression"] for action, args in services.calls if action == "dynamodb:updateItem"]
        self.assertTrue(writes[0].startswith("SET diagnosed_at"))
        self.assertEqual("recoveryFailed", row["incident_status"])
        self.assertEqual(1, len(services.messages))

    def test_scheduled_monitor_publishes_only_a_reserved_notice_and_never_retries_sns(self):
        calls = []
        key = "sql-monitor-notice#" + "1" * 64
        event = {"operation": "reviewSqlCoordinator", "scheduledAt": NOW}

        class Gateway:
            def call(self, action, args):
                calls.append((action, args))
                if action == "lambda:invoke":
                    return {"Payload": {"status": "reviewed", "notice": {
                        "noticeKey": key, "code": "INCIDENT_EXECUTION_INTERRUPTED", "correlation": INCIDENT
                    } if len(calls) == 1 else None}}
                if action == "sns:publish":
                    raise TaskError("States.Timeout")
                if action == "dynamodb:updateItem":
                    return {}
                raise AssertionError(action)

        self.assertEqual("rejected", Workflow(Gateway()).run(event)[1]["status"])
        self.assertEqual([], calls)
        self.assertEqual("IncidentNotificationUnconfirmed", Workflow(Gateway(), monitor=True).run(event)[0])
        self.assertEqual(key, calls[-1][1]["Key"]["writer_key"]["S"])
        self.assertEqual({"S": "unknown"}, calls[-1][1]["ExpressionAttributeValues"][":result"])
        Workflow(Gateway(), monitor=True).run(event)
        self.assertEqual(1, len([action for action, _ in calls if action == "sns:publish"]))

    def test_backup_health_runs_on_the_monitoring_path_and_publishes_its_notice_once(self):
        calls = []
        key = "sql-monitor-notice#" + "2" * 64
        event = {"operation": "checkSqlBackups", "scheduledAt": NOW}

        class Gateway:
            def call(self, action, args):
                calls.append((action, args))
                if action == "lambda:invoke":
                    return {"Payload": {"status": "healthy", "notice": {
                        "noticeKey": key, "code": "BACKUP_PRODUCER_FAILED_S3_PUT_FAILED", "correlation": key}}}
                if action in {"sns:publish", "dynamodb:updateItem"}:
                    return {}
                raise AssertionError(action)

        self.assertEqual("rejected", Workflow(Gateway()).run(event)[1]["status"])
        Workflow(Gateway(), monitor=True).run(event)
        self.assertEqual({"operation": "checkSqlBackups", "scheduledAt": NOW},
                         {name: calls[0][1]["Payload"][name] for name in ("operation", "scheduledAt")})
        self.assertEqual(["lambda:invoke", "sns:publish", "dynamodb:updateItem"], [action for action, _ in calls])

    def test_service_dispatch_response_loss_only_enters_reconciliation_and_then_escalates(self):
        services = Services(("sqlServiceStopped", "startSqlOnExistingInstance", "recommended"))
        services.recovery = ["response-lost", "pending"]
        workflow = Workflow(services, recovery=True)
        workflow.run()
        self.assertEqual("recoveryIncomplete", services.row()["incident_status"])
        self.assertEqual(1, len(services.payloads("startSqlService")))
        self.assertEqual(6, len(services.payloads("reconcileSqlService")))
        self.assertEqual(6, workflow.waits.count(15))
        self.assertEqual(1, len(services.messages))
        self.assertFalse(any("replacement" in state for state in workflow.transitions))

    def test_enabled_service_strategy_closes_transient_when_gateway_reports_already_healthy(self):
        services = Services(("sqlServiceStopped", "startSqlOnExistingInstance", "recommended"))
        services.recovery = ["alreadyHealthy"]
        Workflow(services, recovery=True).run()
        self.assertEqual("transientResolved", services.row()["incident_status"])
        self.assertEqual([], services.payloads("reconcileSqlService"))

    def test_enabled_service_strategy_does_not_enable_ec2_recovery(self):
        services = Services(("ec2SystemImpaired", "waitForNativeEc2Recovery", "recommended"))
        Workflow(services, recovery=True).run()
        self.assertEqual("recoveryDisabled", services.row()["incident_status"])
        self.assertEqual([], services.payloads("startSqlService"))

    def test_native_wait_can_finish_without_a_guest_reboot(self):
        services = Services(("ec2SystemImpaired", "waitForNativeEc2Recovery", "recommended"))
        workflow = Workflow(services, ec2=True)
        workflow.run()
        self.assertEqual("recovered", services.row()["incident_status"])
        self.assertEqual(2, len(services.payloads("waitForNativeEc2")))
        self.assertIn(60, workflow.waits)
        self.assertEqual([], services.payloads("rebootSqlGuest"))

    def test_native_wait_budget_exhausts_without_mutation(self):
        services = Services(("ec2SystemImpaired", "waitForNativeEc2Recovery", "recommended"))
        services.instance_recovery = ["waitingNative"]
        workflow = Workflow(services, ec2=True, reboot=True)
        workflow.run()
        self.assertEqual("recoveryIncomplete", services.row()["incident_status"])
        self.assertEqual(10, workflow.waits.count(60))
        self.assertEqual(11, len(services.payloads("waitForNativeEc2")))
        self.assertEqual([], services.payloads("rebootSqlGuest"))

    def test_guest_acknowledgement_lost_polls_once_then_can_use_service_recovery(self):
        services = Services(("guestImpaired", "rebootGuest", "recommended"))
        services.instance_recovery = ["response-lost", "sqlStopped"]
        services.recovery = ["pending", "recovered"]
        workflow = Workflow(services, recovery=True, ec2=True, reboot=True)
        workflow.run()
        self.assertEqual("recovered", services.row()["incident_status"])
        self.assertEqual(1, len(services.payloads("rebootSqlGuest")))
        self.assertEqual(1, len(services.payloads("reconcileSqlGuest")))
        forwarded = services.payloads("startSqlService")[0]
        self.assertEqual("sqlStopped", forwarded["ec2Recovery"]["status"])
        self.assertEqual("sqlStopped", json.loads(services.row()["instance_recovery"])["status"])

    def test_post_instance_sql_already_healthy_still_records_instance_recovery(self):
        services = Services(("ec2SystemImpaired", "waitForNativeEc2Recovery", "recommended"))
        services.instance_recovery = ["sqlStopped"]
        services.recovery = ["alreadyHealthy"]
        Workflow(services, recovery=True, ec2=True).run()
        self.assertEqual("recovered", services.row()["incident_status"])
        self.assertEqual("recoverExistingInstance", json.loads(services.row()["outcome"])["handoff"])

    def test_guest_timeout_escalates_and_keeps_replacement_disabled(self):
        services = Services(("guestImpaired", "rebootGuest", "recommended"))
        services.instance_recovery = ["pendingReboot"]
        workflow = Workflow(services, ec2=True, reboot=True)
        workflow.run()
        self.assertEqual("recoveryIncomplete", services.row()["incident_status"])
        self.assertEqual(8, workflow.waits.count(30))
        self.assertEqual(1, len(services.payloads("rebootSqlGuest")))
        self.assertFalse(any("replacement" in state for state in workflow.transitions))

    def test_native_observation_binding_does_not_enable_guest_reboot(self):
        services = Services(("guestImpaired", "rebootGuest", "recommended"))
        Workflow(services, ec2=True).run()
        self.assertEqual("recoveryDisabled", services.row()["incident_status"])
        self.assertEqual([], services.payloads("rebootSqlGuest"))


if __name__ == "__main__":
    unittest.main()
