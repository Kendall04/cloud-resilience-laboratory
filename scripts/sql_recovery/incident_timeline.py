"""Read the DEV SQL incident journal and project a sanitized, verifiable timeline."""

import argparse
import json
import re
import subprocess

from .monitor import attr, epoch, timestamp
from .replacement import recovery_point
from .service import digest


WATCHED_STATES = {
    "Diagnose incident": "diagnosis",
    "Start SQL service": "serviceRecovery",
    "Reconcile SQL service": "serviceReconciliation",
    "Observe native EC2 recovery": "nativeRecovery",
    "Dispatch guest reboot": "guestReboot",
    "Read guest reboot result": "guestReconciliation",
    "Reserve SQL replacement": "replacement",
    "Prepare isolated SQL instance": "candidatePreparation",
    "Prepare candidate data volume": "candidateStorage",
    "Provision candidate TLS": "candidateTls",
    "Verify recovered candidate database": "databaseRecovery",
    "Continue writer promotion": "promotion",
    "Close recovered SQL service": "functionalVerification",
    "Close recovered instance": "functionalVerification",
    "Record verified writer promotion": "functionalVerification",
    "Close transient incident": "transientVerification",
}

PROMOTION_TIMES = {
    "fencedAtEpoch": "fencingVerified",
    "verifiedPointAtEpoch": "recoveryPointRevalidated",
    "networkAtEpoch": "runtimeNetworkVerified",
    "dnsAtEpoch": "writerDnsVerified",
    "committedAtEpoch": "writerCommitted",
    "ecsAtEpoch": "ecsConnectionsVerified",
    "ecsFinalAtEpoch": "applicationFunctionallyVerified",
    "backupAtEpoch": "firstBackupVerified",
}
REPAIR_STATES = {"serviceRecovery", "nativeRecovery", "guestReboot", "replacement"}
TECHNICAL_OPERATIONS = {"prepare_sql_instance", "prepare_recovery_volume", "provision_sql_tls", "recover_database"}


def fields(item, field):
    return json.loads(attr(item, field) or "{}")


def safe_code(value):
    return value if isinstance(value, str) and re.fullmatch("[A-Za-z0-9_-]{1,100}", value) else None


def project(item, history, receipts, *, protected=None, replacement=None):
    timeline = []
    technical = {}

    def add(event, at, source, **details):
        if at is not None:
            timeline.append({"at": at, "event": event, "source": source, **details})

    incident = attr(item, "incident_id")
    diagnosis, promotion = (fields(item, field) for field in ("diagnosis", "promotion"))
    replacement = replacement if replacement is not None else fields(item, "replacement")
    for field, event in (("first_observed_at", "firstObservation"), ("detected_at", "incidentConfirmed"),
                         ("opened_at", "admitted"), ("diagnosed_at", "diagnosisRecorded"), ("completed_at", "finished")):
        add(event, attr(item, field), "journal")
    for entry in history:
        if not entry["type"].endswith("StateEntered"):
            continue
        name = entry.get("stateEnteredEventDetails", {}).get("name")
        if name in WATCHED_STATES:
            add(WATCHED_STATES[name], entry["timestamp"], "executionHistory")
    receipt = promotion.get("receipt")
    facts = receipt["evidence"] if receipt else (protected or {}).get("promotionFacts", {})
    for field, event in PROMOTION_TIMES.items():
        if type(value := facts.get(field)) is int:
            add(event, timestamp(value), "promotionReceipt" if receipt else "currentAuthority")
    for operation, row in receipts.items():
        if operation not in TECHNICAL_OPERATIONS or row["request"]["incidentId"] != incident or (
                row["request"]["operation"] != operation or row["request"]["attemptId"] != replacement.get("attemptId")):
            raise ValueError("Technical receipt outside incident scope")
        technical[operation] = {"status": safe_code(row.get("status")), "code": safe_code(row.get("code"))}
        for action, dispatch in row["dispatches"].items():
            if safe_code(action) and type(dispatch["requestedAt"]) in {int, float}:
                observation = row["observations"].get(action)
                if observation:
                    evidence = {field: value for field, value in observation.items() if field != "evidenceSha256"}
                    if (observation["action"] != action or observation["effectSha256"] != dispatch["effectSha256"] or
                            observation["evidenceSha256"] != digest(evidence)):
                        raise ValueError("Technical evidence changed")
                add("technicalEffectRequested", timestamp(dispatch["requestedAt"]), "technicalReceipt",
                    operation=operation, effect=action, observed=observation is not None)
        # B records dispatch times. An observation without a timestamp stays attributed to its receipt.
    timeline.sort(key=lambda entry: epoch(entry["at"]))

    def first(events):
        return next((epoch(entry["at"]) for entry in timeline if entry["event"] in events), None)

    def last(events):
        return next((epoch(entry["at"]) for entry in reversed(timeline) if entry["event"] in events), None)

    def duration(start, end):
        return int(end - start) if start is not None and end is not None and end >= start else None

    started = first(REPAIR_STATES)
    verified = last({"applicationFunctionallyVerified"}) or first({"functionalVerification", "transientVerification"})
    result = {"incidentId": incident, "executionId": attr(item, "execution_id"), "status": attr(item, "incident_status"),
              "interruption": safe_code(attr(item, "interruption")), "notification": attr(item, "notification_state"),
              "notificationRef": attr(item, "notification_ref"),
              "classification": safe_code(diagnosis.get("classification")), "strategy": safe_code(diagnosis.get("strategy")),
              "reason": safe_code(fields(item, "outcome").get("reason")),
              "repairResults": {name: {"status": safe_code(value.get("status")),
                                       "code": safe_code(value.get("code") or value.get("reason"))}
                                for name, value in (("sql", fields(item, "recovery")),
                                                    ("ec2", fields(item, "instance_recovery")),
                                                    ("replacement", replacement), ("promotion", promotion)) if value},
              "technicalOperations": technical,
              "durationSeconds": {
                  "detection": duration(first({"firstObservation"}), first({"incidentConfirmed"})),
                  "diagnosis": duration(first({"diagnosis"}), last({"diagnosisRecorded"})),
                  "repairThroughClosure": duration(started, last({"finished"})),
                  "repairThroughFunctionalVerification": duration(started, verified),
                  "incidentThroughFunctionalVerification": duration(first({"incidentConfirmed"}), verified),
              }, "timeline": timeline}
    if point := replacement.get("recoveryPoint"):
        result["recoveryPoint"] = {field: point[field] for field in ("kind", "capturedAt", "ageSecondsAtSelection")}
    if continuation := attr(item, "continuation_execution"):
        # The continuation acts under the original token; its own Standard history is read separately.
        result["continuation"] = {"executionId": continuation,
                                  "count": int((item.get("continuations") or {}).get("N", "0"))}
    if protected:
        result["protectedWork"] = {name: protected[name] for name in ("pendingEffect", "promotionStep")}
    return result


def load_incident(aws, account, region, incident):
    if (not re.fullmatch(r"[0-9]{12}", account) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[0-9]", region) or
            not re.fullmatch(r"[0-9a-f]{64}", incident)):
        raise ValueError("Invalid incident scope")
    table = f"arn:aws:dynamodb:{region}:{account}:table/demo-dev-data-sql-writer-authority"

    def get(name):
        return aws("dynamodb", "get-item", "--table-name", table, "--consistent-read",
                   "--key", json.dumps({"writer_key": {"S": name}}, separators=(",", ":"))).get("Item")

    item = get("sql-incident#" + incident)
    if not item or attr(item, "incident_id") != incident:
        raise ValueError("Incident journal not found")
    execution = attr(item, "execution_id")
    prefix = f"arn:aws:states:{region}:{account}:execution:demo-dev-sql-incident-coordinator:"
    if not execution.startswith(prefix) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", execution[len(prefix):]):
        raise ValueError("Incident execution scope changed")
    try:
        history = aws("stepfunctions", "get-execution-history", "--execution-arn", execution,
                      "--no-include-execution-data")["events"]
    except subprocess.CalledProcessError as error:
        if "(ExecutionDoesNotExist)" not in (error.stderr or ""):
            raise
        history = None
    receipts, replacement, protected = {}, fields(item, "replacement"), None
    if attr(item, "incident_status") in {"inProgress", "interrupted", "recoveryIncomplete", "replacementIncomplete",
                                         "promotionBlocked", "promotionIncomplete", "candidateAwaitingPromotion"}:
        current = get("sql-primary") or {}
        state = fields(current, "state")
        hold = state.get("replacement") or {}
        owner = (state.get("lease") or {}).get("token", {}).get("execution_id")
        if owner == execution:
            stage = hold.get("promotion") or {}
            protected = {"pendingEffect": safe_code((state.get("pending") or {}).get("action")),
                         "promotionStep": safe_code(stage.get("step")),
                         "promotionFacts": json.loads(stage.get("evidence") or "{}")}
            if hold.get("incident_id") == incident and not replacement.get("receiptKeys"):
                attempt = hold["attempt_id"]
                replacement = {**replacement, "attemptId": attempt, "recoveryPoint": recovery_point(json.loads(hold["plan"])),
                               "receiptKeys": {operation: "sql-operation#" + digest(["dev", incident, attempt, operation])
                                               for operation in sorted(TECHNICAL_OPERATIONS)}}
    for operation, name in replacement.get("receiptKeys", {}).items():
        if operation not in TECHNICAL_OPERATIONS or (
                name != "sql-operation#" + digest(["dev", incident, replacement["attemptId"], operation])):
            raise ValueError("Technical receipt key outside scope")
        if row := get(name):
            receipt = fields(row, "receipt")
            if (attr(row, "writer_key") != name or row["schema_version"]["N"] != "1" or
                    int(row["revision"]["N"]) != receipt["revision"] or
                    receipt["requestSha256"] != digest(receipt["request"])):
                raise ValueError("Technical receipt identity changed")
            receipts[operation] = receipt
    result = {**project(item, history or [], receipts, protected=protected, replacement=replacement),
              "workflowHistoryAvailable": history is not None}
    if reference := result["notificationRef"]:
        notice = get(reference) if re.fullmatch(r"sql-monitor-notice#[0-9a-f]{64}", reference) else None
        if not notice or (attr(notice, "incident_id"), attr(notice, "related_execution")) != (incident, execution):
            raise ValueError("Notice scope changed")
        result["notification"] = attr(notice, "notification_state")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--incident-id", required=True)
    args = parser.parse_args()

    def aws(*arguments):
        completed = subprocess.run(["aws", *arguments, "--region", args.region, "--output", "json", "--no-cli-pager"],
                                   capture_output=True, text=True, check=True, timeout=45)
        return json.loads(completed.stdout)

    try:
        report = load_incident(aws, args.account, args.region, args.incident_id)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        parser.exit(1, "SQL incident timeline could not be verified. Check the journal and execution permissions.\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
