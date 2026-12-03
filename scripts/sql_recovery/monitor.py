"""Review overdue SQL work and persist bounded, deduplicated operator notices."""

from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from .dynamodb import key


INCIDENT_PREFIX = "sql-incident#"
NOTICE_PREFIX = "sql-monitor-notice#"
TLS_KEY = "sql-tls-health"
WORKFLOW_BUDGET_SECONDS = 7200
REVIEW_GRACE_SECONDS = 300
DAY = 86400
TERMINAL_EXECUTIONS = {"TIMED_OUT", "ABORTED", "FAILED", "SUCCEEDED"}


def timestamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def epoch(value):
    time = datetime.fromisoformat(value)
    if time.tzinfo is None:
        raise ValueError("Timestamp needs an offset")
    return time.timestamp()


def attr(item, field):
    return item.get(field, {}).get("S")


def conditional(error):
    response = getattr(error, "response", None) or {}
    return response.get("Error", {}).get("Code") == "ConditionalCheckFailedException" or (
        response.get("Error", {}).get("Code") == "TransactionCanceledException" and any(
            entry.get("Code") == "ConditionalCheckFailed" for entry in response.get("CancellationReasons", [])))


def execution_absent(error):
    return (getattr(error, "response", None) or {}).get("Error", {}).get("Code") == "ExecutionDoesNotExist"


def paused_by_maintenance(writer):
    from .maintenance import TlsMaintenance

    return TlsMaintenance.resume_owed(writer)


class Monitor:
    def __init__(self, store, states, prefix, clock):
        self.store, self.states, self.prefix, self.clock = store, states, prefix, clock
        self.db, self.table = store.client, store.table_arn

    def item(self, name):
        return self.db.get_item(TableName=self.table, Key=key(name), ConsistentRead=True).get("Item", {})

    def execution(self, arn):
        if not isinstance(arn, str) or not arn.startswith(self.prefix):
            raise ValueError("Unexpected coordinator execution")
        answer = self.states.describe_execution(executionArn=arn)
        if answer["executionArn"] != arn or answer["stateMachineArn"] != self.prefix.removesuffix(":").replace(
                ":execution:", ":stateMachine:", 1):
            raise ValueError("Execution scope changed")
        return answer

    def notice(self, code, scope, *, incident=None, execution=None, closure=None, writer_revision=None):
        name = NOTICE_PREFIX + sha256(json.dumps([code, scope], separators=(",", ":")).encode()).hexdigest()
        fields = {"code": code, "created_at": timestamp(self.clock()), "notification_state": "reserved"}
        if incident is not None:
            fields["incident_id"] = incident
        if execution is not None:
            fields["related_execution"] = execution
        put = {"TableName": self.table, "Item": {**key(name), **{field: {"S": value} for field, value in fields.items()}},
               "ConditionExpression": "attribute_not_exists(writer_key)"}
        writes = [{"Put": put}]
        if closure:
            writes.append({"Update": {
                "TableName": self.table, "Key": key(INCIDENT_PREFIX + incident),
                "ConditionExpression": "incident_status = :running AND execution_id = :owner",
                "UpdateExpression": "SET incident_status = :interrupted, completed_at = :at, interruption = :cause, notification_ref = :ref",
                "ExpressionAttributeValues": {":running": {"S": "inProgress"}, ":owner": {"S": execution},
                                              ":interrupted": {"S": "interrupted"}, ":at": {"S": closure[0]},
                                              ":cause": {"S": closure[1]}, ":ref": {"S": name}},
            }})
        if writer_revision is not None:
            writes.append(self.writer_check(writer_revision))
        try:
            if len(writes) == 1:
                self.db.put_item(**put)
            else:
                self.db.transact_write_items(TransactItems=writes)
        except Exception as error:
            if conditional(error):
                return None
            # Unknown reservation must never authorize a publication.
            raise
        return {"noticeKey": name, "code": code, "correlation": incident or execution or name}

    def overdue(self, cutoff):
        args = {"TableName": self.table, "IndexName": "incident-status", "Limit": 6, "Select": "ALL_PROJECTED_ATTRIBUTES",
                "KeyConditionExpression": "incident_status = :running AND opened_at < :cutoff",
                "ExpressionAttributeValues": {":running": {"S": "inProgress"}, ":cutoff": {"S": cutoff}}}
        for _ in range(2):
            page = self.db.query(**args)
            for entry in page["Items"]:
                name = attr(entry, "writer_key") or ""
                if not re.fullmatch(r"sql-incident#[0-9a-f]{64}", name):
                    raise ValueError("Unexpected incident index entry")
                item = self.item(name)
                if attr(item, "incident_status") == "inProgress" and attr(item, "opened_at") < cutoff:
                    yield item
            if not page.get("LastEvaluatedKey"):
                return
            args["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        yield None

    def review(self):
        now = self.clock()
        for item in self.overdue(timestamp(now - WORKFLOW_BUDGET_SECONDS - REVIEW_GRACE_SECONDS)):
            if item is None:
                notice = self.notice("INCIDENT_REVIEW_BACKLOG", int(now // DAY))
            else:
                owner, incident = attr(item, "execution_id"), attr(item, "incident_id")
                if not re.fullmatch("[0-9a-f]{64}", incident or "") or attr(item, "writer_key") != INCIDENT_PREFIX + incident:
                    raise ValueError("Incident index scope changed")
                notice = self.review_incident(incident, owner)
            if notice:
                return notice

        lifecycle = self.store.load_lifecycle()
        if (lifecycle and lifecycle["status"] in {"retiring", "discarding"} and
                lifecycle.get("reservedAtEpoch", 0) + WORKFLOW_BUDGET_SECONDS < now):
            code = "WRITER_RETIREMENT_UNFINISHED" if lifecycle["status"] == "retiring" else "CANDIDATE_DISCARD_UNFINISHED"
            notice = self.notice(code, lifecycle["query"]["requestId"])
            if notice:
                return notice
        writer = self.store.load()
        if writer is None or writer.lease is None or writer.lease.expires_at > now:
            return None
        code = ("WRITER_EFFECT_UNRECONCILED" if writer.pending else
                "WRITER_PROMOTION_UNFINISHED" if writer.replacement and writer.replacement.promotion else
                "WRITER_CANDIDATE_RESERVED" if writer.replacement else
                # A maintenance ended after pausing the producer and before resuming it; the next run resumes it.
                "SQL_BACKUPS_PAUSED" if paused_by_maintenance(writer) else None)
        if code:
            owner = writer.lease.token.execution_id
            incident = writer.replacement.incident_id if writer.replacement else self.execution_incident(owner)
            if incident:
                item = self.item(INCIDENT_PREFIX + incident)
                same_execution = attr(item, "execution_id") == owner
                status = attr(item, "incident_status")
                notified = attr(item, "notification_state") in {"accepted", "reserved", "unknown"}
                watchdog_reference = attr(item, "notification_ref") or ""
                if same_execution and (notified and status in {"recoveryIncomplete", "promotionIncomplete",
                                                                "promotionBlocked", "replacementIncomplete",
                                                                "candidateAwaitingPromotion"} or
                                       re.fullmatch(r"sql-monitor-notice#[a-f0-9]{64}", watchdog_reference)):
                    return None
            return self.notice(code, [writer.generation, writer.authority_version],
                               incident=incident, execution=owner)
        return None

    def review_incident(self, incident, owner):
        try:
            execution = self.execution(owner)
        except Exception as error:
            if not execution_absent(error):
                raise
            # An aged-out history or an unavailable execution is never a terminal proof.
            return self.notice("INCIDENT_EXECUTION_NOT_VERIFIABLE", owner, incident=incident, execution=owner)
        status = execution["status"]
        if status in TERMINAL_EXECUTIONS:
            ended = timestamp(execution["stopDate"].timestamp())
            return self.notice("INCIDENT_EXECUTION_INTERRUPTED", owner, incident=incident,
                               execution=owner, closure=(ended, status))
        return self.notice("INCIDENT_EXECUTION_OVER_BUDGET", owner, incident=incident, execution=owner)

    def execution_incident(self, owner):
        try:
            execution = self.execution(owner)
        except Exception as error:
            if execution_absent(error):
                return None
            raise
        envelope = json.loads(execution.get("input") or "{}")
        incident = (envelope.get("detail") or {}).get("incidentId")
        return incident if envelope.get("source") == "demo.sql-recovery" and re.fullmatch(r"[0-9a-f]{64}", incident or "") else None

    def active_incident(self, writer):
        detector = self.item("sql-primary-detector")
        incident = (json.loads(attr(detector, "state") or "{}").get("incident") or {})
        if (incident.get("writerGeneration"), incident.get("authorityVersion")) == (writer.generation, writer.authority_version):
            if epoch(incident["detectedAt"]) + WORKFLOW_BUDGET_SECONDS < self.clock():
                return False
            return attr(self.item(INCIDENT_PREFIX + incident["incidentId"]), "incident_status") in {None, "inProgress"}
        return False

    def tls(self, observer, renew_days, critical_days):
        writer = self.store.load()
        if writer is None or writer.lifecycle is not None:
            return {"status": "inactive"}
        checked_at = int(self.clock())
        scope = f"{writer.generation}:{writer.writer.instance_id}"
        prior = self.item(TLS_KEY)
        if attr(prior, "writer_scope") == scope and int(prior.get("checked_day", {}).get("N", "-1")) >= checked_at // DAY:
            return {"status": "duplicate"}
        observation = observer(writer.writer)
        current = self.store.load()
        if current is None or (current.writer, current.generation, current.lifecycle) != (writer.writer, writer.generation, None):
            return {"status": "writerChanged"}
        observation = observation or {}
        certificate = observation.get("certificate")
        expiry = epoch(certificate["notAfter"]) if certificate else None
        seconds = expiry - checked_at if expiry is not None else None
        busy = (current.pending is not None or current.replacement is not None or
                (current.lease is not None and current.lease.expires_at > checked_at) or self.active_incident(current))
        current_certificate = ({"notAfter": certificate["notAfter"], "sha256": certificate["sha256"]}
                               if certificate else None)
        if not current_certificate and attr(prior, "writer_scope") == scope:
            current_certificate = json.loads(attr(prior, "last_certificate") or "null")
        code, status = tls_status(seconds, busy, renew_days, critical_days)
        report = {"status": status, "code": code, "writerGeneration": current.generation,
                  "authorityVersion": current.authority_version, "checkedAt": timestamp(checked_at)}
        if certificate:
            report["notAfter"] = certificate["notAfter"]
        if status in {"due", "deferred"}:
            # The scheduled renewWriterTls request performs it, with the backup producer paused.
            report["requestedOperation"] = "renewWriterTls"
        if not self.save_health(current, checked_at, report, current_certificate):
            return {"status": "duplicate"}
        critical = current_certificate and epoch(current_certificate["notAfter"]) - checked_at <= critical_days * DAY
        if status in {"expired", "unknown"} or (status in {"due", "deferred"} and critical):
            scope = [current.generation, (certificate["sha256"] if certificate else checked_at // (7 * DAY)),
                     "critical" if critical else "due"]
            notice = self.notice(code, scope, writer_revision=current.revision)
            if notice:
                report["notice"] = notice
        return report

    def save_health(self, writer, checked_at, report, certificate):
        # The observation update is ordered, and a promotion cannot publish a stale last-known certificate.
        row = {**key(TLS_KEY), "checked_epoch": {"N": str(checked_at)}, "checked_day": {"N": str(checked_at // DAY)},
               "writer_scope": {"S": f"{writer.generation}:{writer.writer.instance_id}"},
               "observation": {"S": json.dumps(report, separators=(",", ":"))},
               "last_certificate": {"S": json.dumps(certificate, separators=(",", ":"))}}
        try:
            self.db.transact_write_items(TransactItems=[self.writer_check(writer.revision), {"Put": {
                "TableName": self.table, "Item": row,
                "ConditionExpression": "attribute_not_exists(writer_key) OR writer_scope <> :scope OR checked_day < :day",
                "ExpressionAttributeValues": {":scope": row["writer_scope"], ":day": row["checked_day"]},
            }}])
        except Exception as error:
            if conditional(error):
                return False
            raise
        return True

    def writer_check(self, revision):
        return {"ConditionCheck": {"TableName": self.table, "Key": key("sql-primary"),
                                   "ConditionExpression": "revision = :writer",
                                   "ExpressionAttributeValues": {":writer": {"N": str(revision)}}}}


def tls_status(seconds, busy, renew_days, critical_days):
    if seconds is None:
        return "TLS_EXPIRY_UNCONFIRMED", "unknown"
    if seconds <= 0:
        return "TLS_CERTIFICATE_EXPIRED", "expired"
    if seconds > renew_days * DAY:
        return "TLS_RENEWAL_NOT_DUE", "current"
    if busy:
        return "TLS_RENEWAL_DEFERRED_PROTECTED_WORK", "deferred"
    # A renewal still due near expiry means the scheduled maintenance has not succeeded.
    return ("TLS_RENEWAL_DUE" if seconds > critical_days * DAY else "TLS_RENEWAL_OVERDUE"), "due"
