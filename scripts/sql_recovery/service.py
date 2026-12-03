"""Authorize one service start and reconcile its independently verified outcome."""

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import json
import re
from typing import Protocol

from .authority import (
    AuthorityConflict, AuthorityToken, EffectCheck, EffectIntent, EffectResult, RegistryUnavailable,
    SqlWriterAuthority, WriterIdentity, WriterStore,
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def instant(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("Timestamp requires UTC offset")
    return result.timestamp()


def wire_writer(writer):
    return {
        "instanceId": writer.instance_id, "availabilityZone": writer.availability_zone,
        "provisioningId": writer.provisioning_id, "rootVolumeId": writer.root_volume_id,
        "dataVolumeId": writer.data_volume_id,
    }


class ObservationUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Verification:
    infrastructure_ready: bool
    sql_outcome: str
    sql_code: str
    ec2: dict | None = None
    identity_verified: bool = False
    data_volume_verified: bool = False
    native_recovery_configured: bool = False

    def healthy(self):
        return self.infrastructure_ready and self.sql_outcome == "passed" and self.sql_code == "sql-query-passed"

    def health(self, check):
        return (self.ec2 or {}).get(check, {}).get("outcome")

    def guest_reboot_allowed(self, *, require_sql=True):
        return (self.identity_verified and self.data_volume_verified and (self.ec2 or {}).get("lifecycle") == "running"
                and self.health("guest") == "failed"
                and all(self.health(check) == "passed" for check in ("system", "storage", "maintenance", "zone"))
                and (not require_sql or self.sql_code in {"connection-refused", "sql-timeout"}))


@dataclass(frozen=True)
class CommandReceipt:
    command_id: str
    status: str
    reason: str
    completed_at: str


@dataclass(frozen=True)
class RecoveryRequest:
    incident_id: str
    execution_id: str
    writer: WriterIdentity
    generation: int
    expected_version: int
    assessed_at: int
    dispatch_before: int
    strategy: str = "startSqlOnExistingInstance"
    boot_id: str | None = None

    @property
    def token(self):
        return AuthorityToken(self.execution_id, self.expected_version + 1)

    def intent(self, document, version):
        request = {**asdict(self), "authority_version": self.token.version, "document": document, "version": version}
        return EffectIntent(1, "start-sql", self.writer, self.generation, digest(request))

    def matches(self, state):
        return state.writer == self.writer and state.generation == self.generation


def read_request(payload, account, region, execution_prefix, incident_lifetime, now, *, replacement=False):
    event, diagnosis, execution_id = payload["event"], payload["diagnosis"], payload["executionId"]
    if (not isinstance(execution_id, str) or not execution_id.startswith(execution_prefix) or
            not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", execution_id[len(execution_prefix):]) or
            not isinstance(event, dict) or not isinstance(diagnosis, dict) or
            (event["account"], event["region"], event["source"], event["detail-type"]) !=
            (account, region, "demo.sql-recovery", "SQL Writer Incident")):
        raise ValueError("Recovery scope unverified")
    detail = event["detail"]
    if (detail["schema"], detail["account"], detail["region"], detail["environment"]) != (
        "sql-writer-incident.v2", account, region, "dev"
    ):
        raise ValueError("Incident scope unverified")
    target = detail["writer"]
    writer = WriterIdentity(target["instanceId"], target["availabilityZone"], target["provisioningId"],
                            target["rootVolumeId"], target["dataVolumeId"])
    generation, version = detail["writerGeneration"], detail["authorityVersion"]
    slot, last_observed = instant(detail["scheduledAt"]), instant(detail["lastObservedAt"])
    if (type(generation) is not int or generation < 1 or type(version) is not int or version < 0 or
            slot % 60 != 0 or abs(instant(event["time"]) - last_observed) > 1):
        raise ValueError("Incident identity unverified")
    identity = "/".join(map(str, (account, region, "dev", writer.instance_id, writer.availability_zone,
                                  writer.provisioning_id, writer.root_volume_id, writer.data_volume_id,
                                  generation, version, int(slot))))
    incident = hashlib.sha256(identity.encode()).hexdigest()
    strategies = {"startSqlOnExistingInstance": "sqlServiceStopped", "rebootGuest": "guestImpaired",
                  "waitForNativeEc2Recovery": "ec2SystemImpaired"}
    if replacement:
        strategies = {"evaluateReplacement": "instanceTerminated",
                      "evaluateRetiredWriter": "instanceRetired",
                      "investigateAvailabilityZone": "possibleAvailabilityZoneImpact"}
    strategy = diagnosis["strategy"]
    if (detail["incidentId"] != incident or diagnosis["incidentId"] != incident or
            diagnosis["schema"] != "sql-incident-diagnosis.v2" or diagnosis["writer"] != wire_writer(writer) or
            diagnosis["writerGeneration"] != generation or diagnosis["authorityVersion"] != version or
            strategy not in strategies or strategies[strategy] != diagnosis["classification"] or
            diagnosis["disposition"] != ("escalate" if replacement else "recommended") or
            diagnosis["mutationAuthorized"] is not False):
        raise ValueError("Service recommendation unverified")
    assessed, expires = instant(diagnosis["assessedAt"]), instant(diagnosis["retryUntil"])
    if not last_observed - 10 <= assessed <= expires <= last_observed + incident_lifetime or assessed > now + 5:
        raise ValueError("Service recommendation timestamp unverified")
    boot_id = None
    if strategy == "rebootGuest":
        boot_id = diagnosis["evidence"]["host"]["bootId"]
        if not isinstance(boot_id, str) or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id):
            raise ValueError("Guest boot identity unverified")
    return RecoveryRequest(incident, execution_id, writer, generation, version, int(assessed),
                           int(min(expires, assessed + 90)), strategy, boot_id)


class ServicePort(Protocol):
    def verify(self, request: RecoveryRequest) -> Verification: ...
    def dispatch(self, request: RecoveryRequest, intent: EffectIntent) -> str: ...
    def receipt(self, request: RecoveryRequest, intent: EffectIntent, command_id: str | None) -> CommandReceipt | None: ...


class ServiceRecovery:
    def __init__(self, store: WriterStore, port: ServicePort, document: str, version: str, clock):
        self.store, self.port, self.document, self.version, self.clock = store, port, document, version, clock
        self.authority = SqlWriterAuthority(store, clock=clock)

    @staticmethod
    def result(request, status, reason, command_id=None):
        return {
            "schema": "sql-service-recovery.v1", "incidentId": request.incident_id, "status": status,
            "reason": reason, "commandId": command_id,
        }

    def start(self, request):
        # A dispatch window ends before the shortest possible lease from this call.
        if not self.clock() + 3 < request.dispatch_before:
            return self.result(request, "rejected", "service-diagnosis-stale")
        intent = request.intent(self.document, self.version)
        try:
            token = self.authority.acquire(request.execution_id, request.expected_version, 180,
                                           writer=request.writer, generation=request.generation)
            state = self.authority.state()
            if state.pending is not None:
                return self.result(request, "pending", "effect-already-pending")

            observation = self.port.verify(request)
            if observation.healthy():
                self.authority.release(token)
                return self.result(request, "alreadyHealthy", "sql-already-verified")
            if (not observation.infrastructure_ready or observation.sql_code not in {"connection-refused", "sql-timeout"}
                    or self.clock() + 3 >= request.dispatch_before):
                self.authority.release(token)
                return self.result(request, "blocked", "current-service-preconditions-unverified")

            self.authority.begin_effect(token, intent)
            state = self.authority.state()
            if (not request.matches(state) or state.pending != intent or state.lease is None or
                    state.lease.token != token or self.clock() >= min(state.lease.expires_at, request.dispatch_before)):
                return self.result(request, "pending", "dispatch-authority-unconfirmed")
            command_id = self.port.dispatch(request, intent)
            self.authority.record_dispatch(token, intent, command_id)
            return self.result(request, "pending", "awaiting-service-verification", command_id)
        except (AuthorityConflict, RegistryUnavailable, ObservationUnavailable):
            # The ASL only invokes the readback operation from here, even after a lost acknowledgement.
            return self.result(request, "pending", "service-start-outcome-unconfirmed")

    def reconcile(self, request):
        intent = request.intent(self.document, self.version)
        token = request.token
        try:
            state = self.authority.state()
            if not request.matches(state) or state.authority_version != token.version:
                return self.result(request, "rejected", "writer-or-authority-changed")
            last = state.last_effect
            if state.pending is None and last and last.authority_version == token.version and last.intent == intent:
                self.release_owned(state, token)
                if last.result == EffectResult.APPLIED:
                    return self.result(request, "recovered", "service-and-sql-verified", last.dispatch_id)
                command = self.port.receipt(request, intent, last.dispatch_id)
                if command and command.status == "already-running":
                    return self.result(request, "alreadyHealthy", "sql-already-verified", command.command_id)
                if command and command.status == "blocked":
                    return self.result(request, "blocked", command.reason, command.command_id)
                return self.result(request, "failed", "service-effect-not-applied", last.dispatch_id)
            if state.lease is None or state.lease.token != token:
                return self.result(request, "rejected", "execution-does-not-own-authority")
            if state.pending is None:
                self.release_owned(state, token)
                return self.result(request, "blocked", "no-service-effect-recorded")
            if state.pending != intent:
                return self.result(request, "pending", "operation-identity-unconfirmed")

            command = self.port.receipt(request, intent, state.pending_dispatch_id)
            if command is None or command.status == "unknown":
                return self.result(request, "pending", "ssm-effect-unconfirmed", state.pending_dispatch_id)
            if state.pending_dispatch_id is None:
                state = self.authority.record_dispatch(token, intent, command.command_id)

            if command.status in {"started", "already-running"}:
                verified = self.port.verify(request)
                if not verified.healthy():
                    return self.result(request, "pending", "post-start-sql-or-storage-unverified", command.command_id)
                status, reason = (("recovered", "service-and-sql-verified") if command.status == "started"
                                  else ("alreadyHealthy", "sql-already-verified"))
            else:
                verified = self.port.verify(request) if command.status == "start-failed" else None
                if verified is not None and (not verified.infrastructure_ready or verified.sql_code not in
                                             {"connection-refused", "sql-timeout", "sql-query-passed"}):
                    return self.result(request, "pending", "failed-start-readback-unconfirmed", command.command_id)
                status = "failed" if command.status == "start-failed" else "blocked"
                reason = command.reason

            proof = digest({"command": asdict(command), "verification": asdict(verified) if verified else None})
            expected_check = EffectCheck(token, request.writer, request.generation, intent, state.pending_dispatch_id, proof)
            effect = EffectResult.APPLIED if status == "recovered" else EffectResult.NOT_APPLIED
            reconciler = SqlWriterAuthority(
                self.store, clock=self.clock, verify_effect=lambda check: effect if check == expected_check else None
            )
            reconciler.reconcile_effect(token, intent, proof, release=True)
            return self.result(request, status, reason, command.command_id)
        except (AuthorityConflict, RegistryUnavailable, ObservationUnavailable):
            return self.result(request, "pending", "service-reconciliation-unconfirmed")

    def release_owned(self, state, token):
        if state.lease and state.lease.token == token and self.clock() < state.lease.expires_at:
            self.authority.release(token)
