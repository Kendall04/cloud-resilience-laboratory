"""Continue an incident whose workflow execution ended while the writer still holds its protected work.

An operator starts the coordinator with ``{"operation": "continueIncident", "incidentId": ...}``. The ended
execution's authority token is kept: the same attempt, technical receipts, authorization references and effect
sequence continue, and no intent or epoch is recycled. Before acting, the continuation proves that the incident's
execution and any earlier continuation are terminal, then claims the incident journal with a conditional write,
so at most one execution acts for the token at a time and a bounded number of continuations can follow.

A pending effect is only read back. A service or guest-reboot effect is settled by the existing
reconciliation of that flow, which never sends a command again. A prepared candidate goes on to promotion, and an interrupted promotion whose
window closed with nothing pending gets a new bounded window for the claimant only. A candidate left incomplete after its preparation deadline is recorded as
abandoned, and so is one whose preparation recorded a failure: it keeps the hold, is never promoted or relaunched,
and is removed by an explicit discard or retirement.
"""

import json

from .monitor import TERMINAL_EXECUTIONS
from .replacement import OPERATIONS, PREPARE_INSTANCE, PREPARE_VOLUME, RECOVER_DATABASE, SUCCESS
from .replacement_sources import SourceRejected, require

SCHEMA = "sql-incident-continuation.v1"
ABANDONED = "sql-replacement-abandoned.v1"
MAX_CONTINUATIONS = 3
PROMOTION_WINDOW_SECONDS = 1200


class IncidentJournal:
    """The incident row: a continuation claims it and closes it with conditional writes."""

    def __init__(self, dynamodb, table):
        self.dynamodb, self.table = dynamodb, table

    @staticmethod
    def key(incident_id):
        return {"writer_key": {"S": f"sql-incident#{incident_id}"}}

    def read(self, incident_id):
        item = self.dynamodb.get_item(TableName=self.table, Key=self.key(incident_id), ConsistentRead=True).get("Item")
        if item is None:
            return None
        require(item["writer_key"] == self.key(incident_id)["writer_key"] and
                item["incident_id"] == {"S": incident_id}, "INCIDENT_JOURNAL_SCOPE_CHANGED")
        value = {name: item[name]["S"] for name in ("execution_id", "incident_status", "diagnosis",
                                                      "continuation_execution") if name in item}
        value["continuations"] = int(item["continuations"]["N"]) if "continuations" in item else 0
        return value

    def update(self, incident_id, expression, condition, values):
        # Incident rows are only updated inside transactions, the same way the monitor closes them.
        self.dynamodb.transact_write_items(TransactItems=[{"Update": {
            "TableName": self.table, "Key": self.key(incident_id), "UpdateExpression": expression,
            "ConditionExpression": condition, "ExpressionAttributeValues": values}}])

    def claim(self, incident_id, owner, execution, previous, count):
        condition = ["execution_id = :owner", "incident_status <> :recovered",
                     "continuation_execution = :previous" if previous else "attribute_not_exists(continuation_execution)",
                     "continuations = :count" if count else "attribute_not_exists(continuations)"]
        values = {":owner": {"S": owner}, ":recovered": {"S": "recovered"}, ":me": {"S": execution},
                  ":next": {"N": str(count + 1)}}
        if previous:
            values[":previous"] = {"S": previous}
        if count:
            values[":count"] = {"N": str(count)}
        try:
            self.update(incident_id, "SET continuation_execution = :me, continuations = :next",
                        " AND ".join(condition), values)
        except Exception:
            # A lost acknowledgement is settled by readback; anything else is another claimant.
            current = self.read(incident_id)
            require(current and current.get("continuation_execution") == execution and
                    current["continuations"] == count + 1, "INCIDENT_CONTINUATION_CLAIMED")

    def close(self, incident_id, execution, receipt, field="promotion"):
        """Record the outcome that the continuation completed; a repeat changes nothing."""
        assert field in {"promotion", "recovery"}
        values = {":me": {"S": execution}, ":recovered": {"S": "recovered"},
                  ":at": {"S": receipt["completedAt"]}, ":outcome": {"S": json.dumps(receipt, sort_keys=True)}}
        try:
            self.update(incident_id, f"SET incident_status = :recovered, completed_at = :at, {field} = :outcome",
                        "continuation_execution = :me", values)
        except Exception:
            current = self.read(incident_id)
            require(current and current.get("continuation_execution") == execution and
                    current["incident_status"] == "recovered", "INCIDENT_CLOSURE_UNCONFIRMED")


class IncidentContinuation:
    def __init__(self, store, journal, execution_status, scope_for, clock, *, replacement, promotion, service=None):
        self.store, self.journal, self.clock = store, journal, clock
        self.execution_status, self.scope_for = execution_status, scope_for
        # service(scope) runs the reconciliation of the incident's own service or guest-reboot flow.
        self.replacement, self.promotion, self.service = replacement, promotion, service
        self.authority = replacement.authority

    def respond(self, incident_id, status, code, **values):
        return {"schema": SCHEMA, "incidentId": incident_id, "status": status, "code": code, **values}

    def claimed(self, execution):
        """The replacement's incident check: the original execution, continued by this execution only."""
        def verify(scope):
            item = self.journal.read(scope.incident_id)
            return bool(item and item["execution_id"] == scope.execution_id and
                        item.get("continuation_execution") == execution and item["incident_status"] != "recovered")
        return verify

    def run(self, incident_id, execution, command, *, enabled, promotion_enabled):
        require(command in {"START", "POLL"}, "CONTINUATION_COMMAND_INVALID")
        item = self.journal.read(incident_id)
        require(item is not None, "INCIDENT_NOT_FOUND")
        owner = item["execution_id"]
        require(owner != execution, "INCIDENT_EXECUTION_IS_CALLER")
        state = self.store.load()
        recovered = None
        if state is not None and state.last_promotion:
            receipt = json.loads(state.last_promotion)
            if (receipt["incidentId"], receipt["executionId"]) == (incident_id, owner):
                recovered = receipt
        lease = state.lease if state is not None else None
        if recovered is None:
            require(lease is not None and lease.token.execution_id == owner, "INCIDENT_HAS_NO_PROTECTED_WORK")
        if item.get("continuation_execution") != execution:
            if item["incident_status"] == "recovered":
                return self.respond(incident_id, "BLOCKED", "INCIDENT_ALREADY_RECOVERED")
            if command != "START" or not enabled:
                return self.respond(incident_id, "BLOCKED", "INCIDENT_CONTINUATION_NOT_CLAIMED")
            previous = item.get("continuation_execution")
            for other in filter(None, (owner, previous)):
                # The history of an ended execution can age out; only a terminal status is proof.
                require(self.execution_status(other) in TERMINAL_EXECUTIONS, "INCIDENT_EXECUTION_NOT_TERMINAL")
            require(item["continuations"] < MAX_CONTINUATIONS, "INCIDENT_CONTINUATIONS_EXHAUSTED")
            self.journal.claim(incident_id, owner, execution, previous, item["continuations"])
        if recovered is not None:
            # The ended execution committed the promotion but not its journal; record it under this claim.
            return self.close(incident_id, execution, recovered)
        scope = self.scope_for(item, owner)
        require(scope.incident_id == incident_id and scope.token == lease.token, "INCIDENT_AUTHORITY_CHANGED")
        hold = state.replacement
        if hold is None or hold.incident_id != incident_id:
            if self.service is None:
                return self.respond(incident_id, "BLOCKED", "INCIDENT_EFFECT_REQUIRES_REVIEW",
                                    pending=state.pending.action if state.pending else None)
            return self.reconcile_service(scope, incident_id, execution)
        if hold.continuation is None:
            return self.prepare(scope, hold, command, enabled)
        if json.loads(hold.continuation).get("schema") == ABANDONED:
            return self.respond(incident_id, "BLOCKED", "CANDIDATE_ABANDONED", requiresRetirement=True)
        if self.promotion is None:
            return self.respond(incident_id, "BLOCKED", "PROMOTION_BINDING_UNAVAILABLE")
        now = int(self.clock())
        if hold.promotion and state.pending is None and now >= lease.expires_at and enabled and promotion_enabled:
            # Only the claimant reaches this point; the workflow budget and the continuation limit bound it.
            self.authority.reopen_promotion(state, scope.token, now + PROMOTION_WINDOW_SECONDS)
        reply = self.promotion.run(scope, command, enabled=enabled and promotion_enabled)
        if reply["status"] == "PROMOTED":
            return self.close(incident_id, execution, reply["receipt"])
        return self.relay(incident_id, "promotion", reply)

    def reconcile_service(self, scope, incident_id, execution):
        """Settle the service or guest-reboot flow under its own token; readback only, never a second command."""
        result = self.service(scope)
        status, reason = str(result.get("status")), result.get("reason")
        if status in {"recovered", "alreadyHealthy"}:
            from .replacement_sources import utc
            self.journal.close(incident_id, execution, dict(result, completedAt=utc(self.clock())), field="recovery")
            return self.respond(incident_id, "RECOVERED", "SERVICE_RECOVERY_VERIFIED", phase="service", recovery=result)
        if status.startswith("pending"):
            return self.respond(incident_id, "UNKNOWN", "SERVICE_READBACK_REQUIRED", phase="service", reason=reason,
                                nextCommand="POLL")
        # A failed, blocked or released flow keeps nothing reserved; the operator reviews the reason.
        return self.respond(incident_id, "BLOCKED", "SERVICE_RECOVERY_NOT_COMPLETED", phase="service",
                            serviceStatus=status, reason=reason)

    def prepare(self, scope, hold, command, enabled):
        """Read back the preparation in order; it only proceeds within the original deadline."""
        for operation in OPERATIONS:
            row = self.replacement.read(scope, hold, operation)
            if operation != RECOVER_DATABASE and row and (row.get("status"), row.get("code")) == (
                    "SUCCEEDED", SUCCESS[operation]):
                continue
            reply = self.replacement.invoke(scope, operation, command, enabled=enabled)
            if reply["status"] == "CANDIDATE_READY":
                return self.respond(scope.incident_id, "IN_PROGRESS", "CANDIDATE_AWAITING_PROMOTION",
                                    phase="replacement", nextCommand="START")
            if reply["code"] == "REPLACEMENT_READBACK_DEADLINE" or (
                    reply["status"] == "FAILED" and operation != PREPARE_INSTANCE):
                # A recorded failure is final for this attempt: the launched candidate can only be removed.
                return self.abandon(scope, hold)
            return self.relay(scope.incident_id, "replacement", reply)
        return self.respond(scope.incident_id, "UNKNOWN", "REPLACEMENT_CHECKPOINT_UNCONFIRMED", nextCommand="POLL")

    def abandon(self, scope, hold):
        """Record what retirement must remove once nothing is pending; the hold stays and nothing is relaunched."""
        state = self.authority.state()
        if state.pending is not None:
            return self.respond(scope.incident_id, "UNKNOWN", "REPLACEMENT_READBACK_DEADLINE", phase="replacement",
                                nextCommand="POLL")
        try:
            launch = self.replacement.confirmed(scope, hold, PREPARE_INSTANCE)
        except SourceRejected:
            # Without a confirmed launch there is no identity to retire; the hold waits for review.
            return self.respond(scope.incident_id, "BLOCKED", "CANDIDATE_IDENTITY_UNCONFIRMED")
        volume = self.replacement.read(scope, hold, PREPARE_VOLUME) or {}
        data = volume.get("result", {}).get("volumeId") if volume.get("status") == "SUCCEEDED" else None
        if data is None:
            # A volume created for the candidate before its preparation stopped is still the candidate's.
            created = [entry["result"]["volumeId"] for action, entry in sorted(volume.get("observations", {}).items())
                       if action.startswith("create-") and action.endswith("-volume")]
            data = created[0] if created else None
        candidate = {"instance_id": launch["instanceId"], "availability_zone": launch["availabilityZone"],
                     "provisioning_id": launch["provisioningId"], "root_volume_id": launch["rootVolumeId"],
                     "data_volume_id": data}
        record = {"schema": ABANDONED, "incidentId": scope.incident_id, "attemptId": hold.attempt_id,
                  "authorityVersion": scope.token.version, "writerGeneration": scope.generation,
                  "candidate": candidate}
        self.authority.replacement_checkpoint(scope.token, hold, json.dumps(record, sort_keys=True))
        return self.respond(scope.incident_id, "BLOCKED", "CANDIDATE_ABANDONED", requiresRetirement=True,
                            candidate=candidate)

    def close(self, incident_id, execution, receipt):
        # The same shape the workflow records, so the timeline reads a continued promotion like any other.
        outcome = {"status": "PROMOTED", "code": "WRITER_PROMOTION_VERIFIED", "receipt": receipt,
                   "completedAt": self.timestamp(receipt)}
        self.journal.close(incident_id, execution, outcome)
        return self.respond(incident_id, "RECOVERED", "WRITER_PROMOTION_VERIFIED", receipt=receipt)

    @staticmethod
    def timestamp(receipt):
        from .replacement_sources import utc
        return utc(receipt["completedAtEpoch"])

    def relay(self, incident_id, phase, reply):
        values = {name: reply[name] for name in ("nextCommand", "operation", "step") if name in reply}
        return self.respond(incident_id, reply["status"], reply["code"], phase=phase, **values)
