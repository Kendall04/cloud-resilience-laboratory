"""Explicit commissioning and retirement against the same writer registry."""

from dataclasses import asdict, replace
import json
import re

from .authority import RegistryUnavailable, WriterIdentity
from .monitor import TERMINAL_EXECUTIONS
from .replacement_sources import require
from .service import digest


OPERATIONS = {"initializeWriter", "retireWriter", "renewWriterTls", "continueIncident", "discardCandidate"}


def request(value, execution, execution_prefix):
    # The daily schedule sends renewWriterTls with its time only; each renewal derives its own attempt.
    if isinstance(value, dict) and value.get("operation") == "renewWriterTls" and set(value) <= {"operation", "scheduledAt"}:
        value = {"operation": "renewWriterTls", "requestId": "scheduled-tls"}
    # An operator continues an ended incident, or discards its candidate, by the incident's journal identity.
    if (isinstance(value, dict) and value.get("operation") in {"continueIncident", "discardCandidate"} and
            set(value) == {"operation", "incidentId"}):
        require(isinstance(value["incidentId"], str) and re.fullmatch(r"[0-9a-f]{64}", value["incidentId"]),
                "LIFECYCLE_INPUT_UNVERIFIED")
        value = {"operation": value["operation"], "requestId": value["incidentId"]}
    require(isinstance(value, dict) and set(value) <= {"operation", "requestId", "deleteDataVolumes"},
            "LIFECYCLE_INPUT_UNVERIFIED")
    operation, request_id = value.get("operation"), value.get("requestId")
    require(isinstance(execution, str) and execution.startswith(execution_prefix) and
            re.fullmatch(r"[A-Za-z0-9_-]{1,80}", execution[len(execution_prefix):]) and
            isinstance(operation, str) and operation in OPERATIONS and
            isinstance(request_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", request_id), "LIFECYCLE_INPUT_UNVERIFIED")
    ids = value.get("deleteDataVolumes", [])
    require(isinstance(ids, list) and len(ids) <= 16 and
            all(isinstance(item, str) and re.fullmatch(r"vol-[0-9a-f]{17}", item) for item in ids) and
            len(ids) == len(set(ids)) and (operation == "retireWriter" or "deleteDataVolumes" not in value),
            "LIFECYCLE_VOLUMES_UNVERIFIED")
    return {"operation": operation, "requestId": request_id, "deleteDataVolumes": sorted(ids)}


def result(status, code, query=None, **values):
    return {"schema": "sql-writer-lifecycle.v1", "status": status, "code": code,
            **({"requestId": query["requestId"]} if query else {}), **values}


INITIAL_STATUSES = {"initializing", "commissioning", "commissioned", "initialFailed"}
# A writer whose earlier candidate was discarded keeps serving; its reservation admits a new request.
RESERVABLE = {"initialFailed", "commissioned", "discarded"}
# A retirement or discard effect is a single permitted deletion. Well past its dispatch (longer than the gateway can
# still be sending it), a resource that preflight still finds exactly as before was never changed: the permit lapses
# and the next START sends it again, so a refused call (AccessDenied, throttling) never blocks the request forever.
EFFECT_RETRY_SECONDS = 300


class Lifecycle:
    def __init__(self, store, port, binding, clock, *, initial=None, execution_status=None):
        self.store, self.port, self.binding, self.clock = store, port, binding, clock
        self.initial, self.execution_status = initial, execution_status

    def lease_ended(self, writer):
        """The writer's lease can no longer be used: it expired, or the execution that owns it has ended.

        Only a terminal status of that exact execution counts; an unknown or aged-out one waits for the expiry.
        """
        lease = writer.lease if writer else None
        if lease is None or lease.expires_at <= int(self.clock()):
            return True
        return self.execution_status is not None and             self.execution_status(lease.token.execution_id) in TERMINAL_EXECUTIONS

    def save(self, before, after, writer, updated=None):
        after = {**after, "revision": before["revision"] + 1 if before else 1}
        if not self.store.change_lifecycle(before, after, writer, updated):
            raise RegistryUnavailable("SQL lifecycle ownership changed")
        return after

    def run(self, query, command, *, enabled, execution=None):
        # Certificate renewal runs under the writer's own lease, never as a lifecycle reservation.
        require(query["operation"] in {"initializeWriter", "retireWriter", "discardCandidate"},
                "LIFECYCLE_INPUT_UNVERIFIED")
        row = self.store.load_lifecycle()
        writer = self.store.load()
        initial = query["operation"] == "initializeWriter"
        discard = query["operation"] == "discardCandidate"
        if row is not None and row["query"] == query:
            require(row["binding"] == self.binding, "LIFECYCLE_BINDING_CHANGED")
            if row["status"] == "retired":
                return result("RETIRED", "RUNTIME_RETIREMENT_CONFIRMED", query)
            if row["status"] == "discarded":
                return result("DISCARDED", "CANDIDATE_DISCARD_CONFIRMED", query)
            if row["status"] in INITIAL_STATUSES:
                require(self.initial is not None, "INITIAL_BOOTSTRAP_UNAVAILABLE")
                return self.initial.run(row, command, enabled=enabled)
            return self.retire(row, writer, command, enabled)
        if row is not None:
            # A first writer that failed, was commissioned or never launched anything can only be retired;
            # it is never re-initialized while another reservation exists.
            unstarted = row["status"] == "initializing" and row["pending"] is None and row["sequence"] == 0
            require(not initial and (row["status"] in RESERVABLE or unstarted) and
                    row["binding"] == self.binding, "LIFECYCLE_ALREADY_RESERVED")
        require(enabled, "LIFECYCLE_DISABLED")
        if command != "START":
            return result("IN_PROGRESS", "LIFECYCLE_ADMISSION_NOT_OBSERVED", query, nextCommand="START")
        if initial:
            require(writer is None, "WRITER_ALREADY_REGISTERED")
            require(self.initial is not None, "INITIAL_BOOTSTRAP_UNAVAILABLE")
            self.port.verify_empty()
            attempt = "sql-initial-" + digest([self.binding, query["requestId"]])[:40]
            row = self.initial.reserve(row, query, self.binding, attempt, execution)
            return self.initial.run(row, command, enabled=enabled)
        if discard:
            candidate, keep = discard_identity(writer, query["requestId"], int(self.clock()),
                                               ended=self.lease_ended(writer))
            plan = self.port.discard_plan(candidate, keep)
            # The ended incident's token loses its lease; the hold stays until the candidate is gone.
            updated = replace(writer, revision=writer.revision + 1, lease=None)
            self.save(row, {"query": query, "binding": self.binding, "status": "discarding", "plan": plan,
                            "candidate": candidate, "keep": keep, "reservedAtEpoch": int(self.clock()),
                            "cursor": 0, "pending": False}, writer, updated)
            return result("IN_PROGRESS", "CANDIDATE_DISCARD_RESERVED", query, nextCommand="START")
        identities = retirement_identities(writer, int(self.clock()), ended=self.lease_ended(writer))
        candidate = row.get("candidate") if row is not None and row["status"] == "initialFailed" else None
        if candidate and candidate not in identities:
            identities.append(candidate)
        plan = self.port.plan(identities, query["deleteDataVolumes"], writer)
        updated = (replace(writer, revision=writer.revision + 1, authority_version=writer.authority_version + 1,
                           lifecycle="retiring", lease=None, replacement=None) if writer else None)
        row = self.save(row, {"query": query, "binding": self.binding, "status": "retiring", "plan": plan,
                              "reservedAtEpoch": int(self.clock()), "cursor": 0, "pending": False}, writer, updated)
        return result("IN_PROGRESS", "RETIREMENT_RESERVED", query, nextCommand="START")

    def retire(self, row, writer, command, enabled):
        discarding = row["status"] == "discarding"
        if discarding:
            hold = writer.replacement if writer else None
            require(writer is not None and writer.lifecycle is None and writer.lease is None and
                    writer.pending is None and hold is not None and hold.incident_id == row["query"]["requestId"],
                    "DISCARD_AUTHORITY_UNVERIFIED")
        else:
            require(row["status"] == "retiring" and (writer is None or writer.lifecycle == "retiring"),
                    "RETIREMENT_AUTHORITY_UNVERIFIED")
        query, index, plan = row["query"], row["cursor"], row["plan"]
        if index == len(plan) and discarding:
            # Only the candidate is gone: the writer keeps its identity, generation and data, and is free again.
            leftovers = self.port.verify_discarded(row["candidate"], row["keep"], writer.writer)
            updated = replace(writer, revision=writer.revision + 1, replacement=None)
            self.save(row, {**row, "status": "discarded", "completedAtEpoch": int(self.clock())}, writer, updated)
            return result("DISCARDED", "CANDIDATE_DISCARD_CONFIRMED", query, unregisteredResources=leftovers)
        if index == len(plan):
            late = self.port.late_snapshots(plan)
            if late:
                # A point DLM completed after the plan was recorded is removed under the same reservation.
                self.save(row, {**row, "plan": plan + late}, writer)
                return result("IN_PROGRESS", "RETIREMENT_SNAPSHOTS_ADDED", query, nextCommand="START")
            self.port.verify_empty()
            updated = replace(writer, revision=writer.revision + 1, lifecycle="retired") if writer else None
            self.save(row, {**row, "status": "retired"}, writer, updated)
            return result("RETIRED", "RUNTIME_RETIREMENT_CONFIRMED", query)
        effect = plan[index]
        if self.port.observed(effect):
            self.save(row, {**row, "cursor": index + 1, "pending": False, "pendingAtEpoch": None}, writer)
            return result("IN_PROGRESS", "RETIREMENT_EFFECT_CONFIRMED", query, nextCommand="START")
        if row["pending"]:
            since = row.get("pendingAtEpoch")
            if since is not None and self.clock() >= since + EFFECT_RETRY_SECONDS and self.port.preflight(effect):
                self.save(row, {**row, "pending": False, "pendingAtEpoch": None}, writer)
                return result("IN_PROGRESS", "RETIREMENT_EFFECT_NOT_APPLIED", query, nextCommand="START")
            return result("UNKNOWN", "RETIREMENT_EFFECT_UNCONFIRMED", query, nextCommand="POLL")
        require(enabled, "LIFECYCLE_DISABLED")
        if command == "START":
            if not self.port.preflight(effect):
                return result("IN_PROGRESS", "RETIREMENT_EFFECT_NOT_READY", query, nextCommand="START")
            self.save(row, {**row, "pending": True, "pendingAtEpoch": int(self.clock())}, writer)
            # The implementation must send at most once and never use SDK mutation retries.
            self.port.dispatch(effect)
            return result("IN_PROGRESS", "RETIREMENT_EFFECT_DISPATCHED", query, nextCommand="POLL")
        return result("IN_PROGRESS", "RETIREMENT_EFFECT_READY", query, nextCommand="START")


def discard_identity(writer, incident_id, now, *, ended=False):
    """The exact candidate of an incident that can only be removed, and the writer volume it must keep.

    The candidate awaits promotion or was abandoned; no promotion was reserved and nothing is pending, so no
    traffic, DNS or generation ever moved to it. A candidate that holds the writer's own data volume (an
    original-volume recovery) never deletes it: that volume is the writer's data and its recovery source.
    """
    require(writer is not None and writer.lifecycle is None and writer.pending is None and
            writer.pending_dispatch_id is None, "WRITER_EFFECT_REQUIRES_RECONCILIATION")
    if writer.lease is not None:
        # The incident that reserved the candidate has ended: no need to wait out its 25-minute lease.
        require(ended or writer.lease.expires_at <= now, "WRITER_MUTATION_AUTHORITY_HELD")
    hold = writer.replacement
    require(hold is not None and hold.incident_id == incident_id and hold.promotion is None and
            hold.continuation is not None, "CANDIDATE_NOT_DISCARDABLE")
    checkpoint = json.loads(hold.continuation)
    require((checkpoint["attemptId"], checkpoint["authorityVersion"], checkpoint["writerGeneration"]) ==
            (hold.attempt_id, writer.authority_version, writer.generation), "RETIREMENT_CHECKPOINT_UNVERIFIED")
    candidate = checkpoint["candidate"]
    require(set(candidate) == {"instance_id", "availability_zone", "provisioning_id", "root_volume_id",
                               "data_volume_id"} and candidate["provisioning_id"] == hold.attempt_id and
            candidate["instance_id"] != writer.writer.instance_id and
            candidate["root_volume_id"] != writer.writer.root_volume_id, "CANDIDATE_IDENTITY_UNVERIFIED")
    original = json.loads(hold.plan)["kind"] == "ORIGINAL_VOLUME"
    data = writer.writer.data_volume_id
    allowed = candidate["data_volume_id"] in (None, data) if original else candidate["data_volume_id"] != data
    require(allowed, "CANDIDATE_DATA_IDENTITY_UNVERIFIED")
    return candidate, data if original else None


def retirement_identities(writer, now, *, ended=False):
    if writer is None:
        return []
    require(writer.lifecycle in (None, "commissioning") and writer.pending is None and writer.pending_dispatch_id is None,
            "WRITER_EFFECT_REQUIRES_RECONCILIATION")
    if writer.lease is not None:
        require(ended or writer.lease.expires_at <= now, "WRITER_MUTATION_AUTHORITY_HELD")
    identities = [asdict(writer.writer)]
    hold = writer.replacement
    if hold is not None:
        require(hold.promotion is None and hold.continuation is not None,
                "REPLACEMENT_REQUIRES_RECONCILIATION")
        checkpoint = json.loads(hold.continuation)
        require((checkpoint["attemptId"], checkpoint["authorityVersion"], checkpoint["writerGeneration"]) ==
                (hold.attempt_id, writer.authority_version, writer.generation), "RETIREMENT_CHECKPOINT_UNVERIFIED")
        if checkpoint.get("schema") == "sql-replacement-abandoned.v1":
            # A partial candidate may have no data volume yet; its host and root are still exact.
            candidate = checkpoint["candidate"]
            require(set(candidate) == {"instance_id", "availability_zone", "provisioning_id", "root_volume_id",
                                       "data_volume_id"}, "RETIREMENT_CHECKPOINT_UNVERIFIED")
            identities.append(candidate)
        else:
            identities.append(asdict(WriterIdentity(**checkpoint["candidate"])))
    return identities
