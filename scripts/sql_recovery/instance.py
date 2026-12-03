"""Observe AWS automatic recovery or converge a single authorized guest reboot."""

from dataclasses import asdict, dataclass, replace

from .authority import AuthorityConflict, EffectCheck, EffectIntent, EffectResult, RegistryUnavailable, SqlWriterAuthority
from .service import ObservationUnavailable, digest


NATIVE_WAIT_SECONDS = 720


@dataclass(frozen=True)
class Host:
    boot_id: str
    sql_service: str
    safe_for_mutation: bool


class InstanceRecovery:
    def __init__(self, store, port, document, version, clock):
        self.store, self.port, self.document, self.version, self.clock = store, port, document, version, clock
        self.authority = SqlWriterAuthority(store, clock=clock)

    def intent(self, request):
        value = {**asdict(request), "authority_version": request.token.version,
                 "document": self.document, "version": self.version}
        return EffectIntent(1, "reboot-guest", request.writer, request.generation, digest(value))

    @staticmethod
    def result(request, status, reason, **fields):
        return {"schema": "sql-instance-recovery.v1", "incidentId": request.incident_id,
                "status": status, "reason": reason, **fields}

    def ready(self, request, observed, host, version, wait_status):
        if observed.healthy() and host.sql_service == "running":
            return self.result(request, "recovered", "same-writer-infrastructure-and-sql-verified")
        if (host.sql_service == "stopped" and host.safe_for_mutation and
                observed.sql_code in {"connection-refused", "sql-timeout"}):
            return self.result(request, "sqlStopped", "instance-ready-sql-service-stopped",
                               authorityVersion=version, assessedAt=int(self.clock()))
        if host.sql_service in {"running", "unknown"} and observed.sql_code in {"connection-refused", "sql-timeout"}:
            return self.result(request, wait_status, "same-writer-sql-startup-unconfirmed")
        return self.result(request, "blocked", "same-writer-sql-or-tls-unverified")

    def wait_native(self, request):
        if self.clock() >= request.assessed_at + NATIVE_WAIT_SECONDS:
            return self.result(request, "blocked", "native-recovery-budget-exhausted")
        try:
            state = self.authority.state()
            if (not request.matches(state) or state.authority_version != request.expected_version or state.pending or
                    (state.lease and self.clock() < state.lease.expires_at)):
                return self.result(request, "rejected", "writer-or-authority-changed")
            observed = self.port.verify(request, passive=True, authority_version=request.expected_version)
            if (observed.ec2 or {}).get("lifecycle") in {"stopping", "stopped", "shutting-down", "terminated"}:
                return self.result(request, "blocked", "writer-left-running-state")
            if observed.health("maintenance") == "failed":
                return self.result(request, "blocked", "aws-maintenance-protected")
            if observed.health("zone") == "failed" or observed.health("storage") == "failed":
                return self.result(request, "blocked", "zone-or-ebs-impaired")
            if observed.health("system") == "failed" and observed.identity_verified and not observed.native_recovery_configured:
                return self.result(request, "blocked", "simplified-recovery-unverified")
            if not observed.infrastructure_ready:
                initializing = any((observed.ec2 or {}).get(check, {}).get("code") == f"{check}-status-initializing"
                                   for check in ("system", "guest"))
                reason = "ec2-health-checks-initializing" if initializing else "aws-recovery-or-control-plane-unconfirmed"
                return self.result(request, "waitingNative", reason)
            host = self.port.observe_host(request)
            if self.authority.state() != state:
                return self.result(request, "rejected", "writer-or-authority-changed")
            return self.ready(request, observed, host, state.authority_version, "waitingNative") if host else self.result(
                request, "waitingNative", "native-host-storage-unconfirmed")
        except (AuthorityConflict, RegistryUnavailable, ObservationUnavailable):
            return self.result(request, "waitingNative", "native-recovery-observation-unavailable")

    def reboot(self, request):
        if not self.clock() + 5 < request.dispatch_before:
            return self.result(request, "rejected", "reboot-diagnosis-stale")
        try:
            token = self.authority.acquire(request.execution_id, request.expected_version, 420,
                                           writer=request.writer, generation=request.generation)
            state = self.authority.state()
            if state.pending:
                return self.result(request, "pendingReboot", "reboot-effect-already-pending")
            observed = self.port.verify(request)
            if observed.healthy():
                self.authority.release(token)
                return self.result(request, "alreadyHealthy", "guest-and-sql-already-healthy")
            if not observed.guest_reboot_allowed():
                self.authority.release(token)
                return self.result(request, "blocked", "guest-reboot-control-plane-unverified")
            host = self.port.observe_host(request)
            if (not host or host.boot_id != request.boot_id or not host.safe_for_mutation or host.sql_service != "stopped"
                    or self.clock() + 5 >= request.dispatch_before):
                self.authority.release(token)
                return self.result(request, "blocked", "guest-boot-storage-or-quiescence-unverified")

            # Recheck control-plane status after waiting for the host, immediately before recording the intent.
            if (not self.port.verify(request, control_only=True).guest_reboot_allowed(require_sql=False) or
                    self.clock() + 3 >= request.dispatch_before):
                self.authority.release(token)
                return self.result(request, "blocked", "guest-reboot-preconditions-changed")
            intent = self.intent(request)
            self.authority.begin_effect(token, intent)
            state = self.authority.state()
            if (not request.matches(state) or state.pending != intent or not state.lease or state.lease.token != token
                    or self.clock() >= min(state.lease.expires_at, request.dispatch_before)):
                return self.result(request, "pendingReboot", "reboot-dispatch-authority-unconfirmed")
            command_id = self.port.dispatch(request, intent)
            self.authority.record_dispatch(token, intent, command_id)
            return self.result(request, "pendingReboot", "awaiting-new-guest-boot", commandId=command_id)
        except (AuthorityConflict, RegistryUnavailable, ObservationUnavailable):
            return self.result(request, "pendingReboot", "reboot-dispatch-unconfirmed")

    def reconcile(self, request):
        intent, token = self.intent(request), request.token
        try:
            state = self.authority.state()
            if not request.matches(state) or state.authority_version != token.version:
                return self.result(request, "rejected", "writer-or-authority-changed")
            last = state.last_effect
            settled = (state.pending is None and last and last.intent == intent and last.authority_version == token.version)
            if settled and last.result == EffectResult.NOT_APPLIED:
                return self.result(request, "blocked", "reboot-not-applied")
            if not settled:
                if not state.lease or state.lease.token != token:
                    return self.result(request, "rejected", "reboot-authority-unconfirmed")
                if state.pending is None:
                    if self.clock() < state.lease.expires_at:
                        self.authority.release(token)
                    return self.result(request, "blocked", "reboot-intent-not-recorded")
                if state.pending != intent:
                    return self.result(request, "pendingReboot", "reboot-intent-unconfirmed")

            verified = self.port.verify(request, passive=bool(settled))
            host = self.port.observe_host(request) if verified.infrastructure_ready else None
            if host and host.boot_id != request.boot_id:
                if settled:
                    if self.authority.state() != state:
                        return self.result(request, "rejected", "writer-or-authority-changed")
                else:
                    # An old command is boot-gated and cannot reboot the new boot, even if delivered late.
                    self.settle(state, request, intent, EffectResult.APPLIED,
                                {"host": asdict(host), "verification": asdict(verified)})
                return self.ready(request, verified, host, token.version, "pendingReboot")
            if not settled:
                command = self.port.receipt(request, intent, state.pending_dispatch_id)
                if command and command.status == "blocked":
                    if state.pending_dispatch_id is None:
                        state = self.authority.record_dispatch(token, intent, command.command_id)
                    self.settle(state, request, intent, EffectResult.NOT_APPLIED, asdict(command))
                    return self.result(request, "blocked", command.reason)
            return self.result(request, "pendingReboot", "new-boot-or-authorized-storage-unconfirmed")
        except (AuthorityConflict, RegistryUnavailable, ObservationUnavailable):
            return self.result(request, "pendingReboot", "reboot-reconciliation-unconfirmed")

    def settle(self, state, request, intent, outcome, evidence):
        proof = digest(evidence)
        check = EffectCheck(request.token, request.writer, request.generation, intent, state.pending_dispatch_id, proof)
        reconciler = SqlWriterAuthority(self.store, clock=self.clock, verify_effect=lambda observed: outcome if observed == check else None)
        reconciler.reconcile_effect(request.token, intent, proof, release=True)

    def service_continuation(self, request, value):
        version = request.expected_version if request.strategy == "waitForNativeEc2Recovery" else request.token.version
        assessed = value["assessedAt"]
        if (value["schema"] != "sql-instance-recovery.v1" or value["incidentId"] != request.incident_id or
                value["status"] != "sqlStopped" or type(value["authorityVersion"]) is not int or
                value["authorityVersion"] != version or
                type(assessed) is not int or not request.assessed_at <= assessed <= request.assessed_at + NATIVE_WAIT_SECONDS or
                assessed > self.clock() + 5):
            raise ValueError("Unverified instance recovery continuation")
        if request.strategy == "rebootGuest":
            state = self.authority.state()
            # The receipt can be superseded only by this continuation's own effect.
            if (not request.matches(state) or not state.last_effect or
                    ((state.last_effect.intent != self.intent(request) or state.last_effect.result != EffectResult.APPLIED)
                     and not (state.last_effect.intent.action == "start-sql" and state.last_effect.authority_version == version + 1))):
                raise ValueError("Guest reboot has no reconciled receipt")
        return replace(request, expected_version=version, assessed_at=assessed, dispatch_before=assessed + 90)
