"""Renew the active writer's SQL certificate with its backup producer paused, under the writer's own authority.

One lease of the registered writer covers the whole maintenance: pause the producer, renew or roll back the
certificate, then resume the producer. Each remote effect is a single permit recorded as the writer's pending
intent and is settled only from the adapter receipt. A pause that finds a running backup, and a renewal that
rolls back, both still end with a resume. An uncertain effect keeps the lease, the pending intent and the
paused producer for review instead of resuming blindly.

The renewal's own deadline ends before the lease so that time remains to resume. A renewal that ended
without sending the certificate install never touched SQL, so the producer is resumed in the same run, also
when the issuer refused and its intent was settled as not applied after the TLS deadline.
"""

from dataclasses import asdict

from .authority import (
    AuthorityConflict, CommitUncertain, EffectIntent, EffectResult, SqlWriterAuthority,
)
from .monitor import TERMINAL_EXECUTIONS
from .replacement_sources import SourceRejected, require, utc

OPERATIONS = ("pause_sql_backups", "renew_sql_tls", "resume_sql_backups")
EFFECTS = {"pause_sql_backups": {"pause-sql-backups"}, "resume_sql_backups": {"resume-sql-backups"},
           "renew_sql_tls": {"prepare-sql-csr", "issue-sql-certificate", "install-sql-certificate"}}
SETTLED = {"pause_sql_backups": {"BACKUPS_PAUSED", "BACKUP_JOB_ACTIVE"},
           "renew_sql_tls": {"TLS_RENEWED", "TLS_RENEWAL_NOT_DUE", "TLS_ROLLED_BACK"},
           "resume_sql_backups": {"BACKUPS_RESUMED"}}
NEXT_START = {"OPERATION_NOT_RECORDED", "EFFECT_REQUIRES_START"}
# The last settled effect of an interrupted maintenance that may have left the producer paused.
PAUSING_EFFECTS = {"pause-sql-backups", "prepare-sql-csr", "issue-sql-certificate", "install-sql-certificate"}
ACTION_OPERATION = {action: operation for operation, actions in EFFECTS.items() for action in actions}
# Bounded like every other mutation window; the issuer admits a TLS deadline at most 30 minutes ahead.
LEASE_SECONDS = 1500
# The renewal ends this long before the lease: the issuer settles within two minutes, the resume needs one.
RESUME_RESERVE_SECONDS = 360
DAY = 86400


class TlsMaintenance:
    def __init__(self, store, receipts, sources, settings, clock, *, tls_transport, persist_tls_authorization,
                 certificate, renew_days=30, execution_status=None):
        self.store, self.receipts, self.sources, self.settings, self.clock = store, receipts, sources, settings, clock
        self.b, self.cloud = sources.adapter, sources.cloud
        self.tls_transport, self.persist_tls_authorization = tls_transport, persist_tls_authorization
        self.certificate, self.renew_days, self.execution_status = certificate, renew_days, execution_status
        self.authority = SqlWriterAuthority(store, clock=clock)

    def respond(self, status, code, **values):
        return {"schema": "sql-tls-maintenance.v1", "status": status, "code": code, **values}

    # Authority ---------------------------------------------------------------------------------------------------

    def admit(self, execution, enabled):
        """The execution's own lease, or a new one when renewal is due and the writer is free."""
        if self.store.load() is None:
            # An empty lab has no certificate to renew; the daily run ends without polling.
            return None, self.respond("INACTIVE", "SQL_WRITER_NOT_REGISTERED")
        state = self.authority.state()
        require(state.lifecycle is None and state.replacement is None, "WRITER_LIFECYCLE_OR_REPLACEMENT_ACTIVE")
        lease = state.lease
        if lease and lease.token.execution_id == execution:
            return state, lease.token
        if (lease and state.pending is not None and state.pending.action in ACTION_OPERATION and
                self.clock() >= lease.expires_at):
            state = self.adopt(state, lease.token, enabled)
            lease = state.lease
        if not self.resume_owed(state):
            not_after = self.certificate(state)
            if not_after is None:
                return state, self.respond("BLOCKED", "TLS_EXPIRY_UNCONFIRMED")
            if not_after - self.clock() > self.renew_days * DAY:
                return state, self.respond("CURRENT", "TLS_RENEWAL_NOT_DUE", notAfterEpoch=not_after)
        require(enabled, "TLS_MAINTENANCE_DISABLED")
        if state.pending is not None or (lease and self.clock() < lease.expires_at):
            return state, self.respond("BLOCKED", "TLS_RENEWAL_DEFERRED_PROTECTED_WORK")
        token = self.authority.acquire(execution, state.authority_version, LEASE_SECONDS, writer=state.writer,
                                       generation=state.generation)
        return self.authority.state(), token

    def adopt(self, state, token, enabled):
        """Read back the pending effect of an ended maintenance under that execution's own token.

        Only a terminal status of the execution that owns the token is proof that no other caller can act for it.
        Readback never dispatches; an effect it cannot settle keeps the lease, the intent and the paused producer.
        """
        if self.execution_status is None or self.execution_status(token.execution_id) not in TERMINAL_EXECUTIONS:
            return state
        self.technical(state, token, ACTION_OPERATION[state.pending.action], "POLL", enabled)
        return self.authority.state()

    @staticmethod
    def resume_owed(state):
        """A maintenance of this writer ended after pausing and before resuming, e.g. its window closed.

        The next run repeats the whole sequence even when the certificate is current: pausing again is a no-op,
        the host answers TLS_RENEWAL_NOT_DUE without restarting SQL, and the producer is resumed.
        """
        # An unsettled maintenance effect, resume included, leaves the producer's state unknown.
        intent, actions = ((state.pending, ACTION_OPERATION) if state.pending is not None else
                           (state.last_effect.intent if state.last_effect else None, PAUSING_EFFECTS))
        return bool(intent and intent.action in actions and intent.target == state.writer and
                    intent.writer_generation == state.generation)

    # Request material --------------------------------------------------------------------------------------------

    def binding(self, state):
        locations = [value for value in self.sources.locations()
                     if value.availability_zone == state.writer.availability_zone]
        require(len(locations) == 1, "WRITER_LOCATION_UNBOUND")
        return locations[0]

    def attempt(self, state, token):
        return "tls-" + self.b.digest([asdict(state.writer), state.generation, token.version])[:40]

    def envelope(self, state, token, operation):
        attempt = self.attempt(state, token)
        return {"schemaVersion": 1, "command": "POLL", "operation": operation,
                "operationId": self.b.digest([attempt, operation]), "incidentId": "maintenance-" + attempt[4:20],
                "environment": "dev", "attemptId": attempt, "leaseEpoch": token.version}

    def start_request(self, state, token, operation):
        request = self.envelope(state, token, operation)
        writer = state.writer
        inputs = {"instanceId": writer.instance_id, "volumeId": writer.data_volume_id}
        authorization = self.b.digest([request, inputs, token.execution_id, state.generation, state.lease.expires_at])
        return dict(request, command="START", mode="MAINTENANCE", activeGeneration=state.generation,
                    candidateGeneration=state.generation, bindingRef=self.b.digest(asdict(self.binding(state))),
                    authorizationRef=authorization, deadlineAt=utc(self.deadline(state, operation)), input=inputs)

    @staticmethod
    def deadline(state, operation):
        reserve = RESUME_RESERVE_SECONDS if operation == "renew_sql_tls" else 0
        return state.lease.expires_at - reserve

    def admission(self, state, token, operation):
        binding = self.binding(state)
        origin = self.sources.origin(state, binding)
        producer = tls_plan = None
        if operation == "renew_sql_tls":
            tls_plan = self.b.TlsPlan(**self.settings["tls_plan"])
        else:
            producer = self.b.BackupProducer("sql-maintenance#" + self.attempt(state, token), utc(state.activated_at))
        return self.b.Admission(token.execution_id, state.lease.expires_at, binding, origin,
                                public_backup_config=self.settings["public_backup_config"], tls_plan=tls_plan,
                                probe_secret=self.settings.get("probe_secret"), producer=producer)

    def read(self, state, token, operation):
        query = self.envelope(state, token, operation)
        row = self.receipts.read(self.b.request_key(query))
        if row is not None:
            request = row["request"]
            require(all(request.get(name) == value for name, value in query.items() if name != "command") and
                    row["requestSha256"] == self.b.digest(request), "TECHNICAL_RECEIPT_SCOPE_CHANGED")
        return row

    def settled(self, state, token, operation):
        row = self.read(state, token, operation)
        if row and row.get("code") in SETTLED[operation] and row.get("status") in {"SUCCEEDED", "FAILED"}:
            return row
        return None

    def renewal_over(self, state, token):
        """The renewal can no longer install a certificate, and never sent one: SQL is untouched, so resume.

        It ended with a recorded failure, such as an issuance settled as not applied, or its deadline passed with
        nothing pending. A sent install keeps the producer paused until its result is read back.
        """
        if state.pending is not None and state.pending.action in EFFECTS["renew_sql_tls"]:
            return False
        row = self.read(state, token, "renew_sql_tls")
        if row and "install-sql-certificate" in row["dispatches"]:
            return False
        return bool(row and row.get("result") is not None) or self.clock() >= self.deadline(state, "renew_sql_tls")

    # Run ---------------------------------------------------------------------------------------------------------

    def run(self, command, *, enabled, execution):
        state, token = self.admit(execution, enabled)
        if isinstance(token, dict):
            return token
        pause = self.settled(state, token, "pause_sql_backups")
        renew = self.settled(state, token, "renew_sql_tls")
        resume = self.settled(state, token, "resume_sql_backups")
        if resume:
            return self.finish(state, token, pause, renew)
        # A pause that found a running backup skips the renewal: the producer is still inhibited, so resume it.
        skip_renewal = pause is not None and pause["code"] == "BACKUP_JOB_ACTIVE"
        operation = ("pause_sql_backups" if pause is None else
                     "renew_sql_tls" if renew is None and not skip_renewal and not self.renewal_over(state, token)
                     else "resume_sql_backups")
        return self.technical(state, token, operation, command, enabled)

    def finish(self, state, token, pause, renew):
        if pause["code"] == "BACKUP_JOB_ACTIVE":
            code = "TLS_RENEWAL_DEFERRED_BACKUP_ACTIVE"
        elif renew is not None:
            code = renew["code"]
        else:
            # The producer was resumed after a renewal that never touched SQL; its own code says why.
            code = (self.read(state, token, "renew_sql_tls") or {}).get("code") or "TLS_RENEWAL_NOT_COMPLETED"
        receipts = {operation: self.b.request_key(self.envelope(state, token, operation)) for operation in OPERATIONS}
        if state.lease and state.lease.token == token and state.pending is None:
            self.authority.release(token)
        status = {"TLS_RENEWED": "RENEWED", "TLS_RENEWAL_NOT_DUE": "CURRENT"}.get(code, "BLOCKED")
        return self.respond(status, code, receipts=receipts, generation=state.generation)

    def technical(self, state, token, operation, command, enabled):
        start = command == "START" and enabled and state.pending is None and self.clock() < state.lease.expires_at
        query = self.start_request(state, token, operation) if start else self.envelope(state, token, operation)
        firmware = self.b.RecoveryAdapter(self.cloud, self.receipts, lambda request: admit(request),
                                          lambda *args: grant(*args), tls=self.tls_transport, clock=self.clock)

        def admit(request):
            current = self.authority.state()
            require(current.lease and current.lease.token == token and current.pending is None and
                    request == self.start_request(current, token, operation), "MAINTENANCE_AUTHORIZATION_CHANGED")
            try:
                return self.admission(current, token, operation)
            except SourceRejected as error:
                raise self.b.Rejected(str(error)) from None

        def grant(request, admission, action, target, effect):
            try:
                current = self.authority.state()
                require(request == self.start_request(current, token, operation) and current.pending is None,
                        "MAINTENANCE_AUTHORIZATION_STALE")
                self.validate(current, token, request, admission, action, target, effect)
                last = current.last_effect
                sequence = last.intent.sequence + 1 if last and last.authority_version == token.version else 1
                intent = EffectIntent(sequence, action, current.writer, current.generation, effect)
                try:
                    self.authority.begin_effect(token, intent)
                except AuthorityConflict as error:
                    # A refusal after the intent was recorded is not a denial: keep the dispatch reconcilable.
                    if isinstance(error, CommitUncertain) or self.authority.state().pending == intent:
                        raise CommitUncertain("Maintenance dispatch permission was not acknowledged") from None
                    raise
            except CommitUncertain:
                raise
            except (AuthorityConflict, SourceRejected):
                return False
            return True

        reply = firmware.invoke(query)
        state = self.settle(token, operation)
        if state.pending:
            return self.respond("UNKNOWN", "TLS_MAINTENANCE_READBACK_REQUIRED", operation=operation, nextCommand="POLL")
        if self.settled(state, token, operation):
            return self.respond("IN_PROGRESS", "TLS_MAINTENANCE_STEP_VERIFIED", operation=operation, nextCommand="START")
        status, code = reply["status"], reply["code"]
        if operation == "renew_sql_tls" and self.renewal_over(state, token):
            return self.respond("IN_PROGRESS", code, operation=operation, producerPaused=True, nextCommand="START")
        if status in {"FAILED", "BLOCKED", "UNKNOWN"} and code not in NEXT_START:
            # Never resume over an unsettled effect or an unclassified failure; the lease keeps others out.
            extra = {"nextCommand": "POLL"} if status == "UNKNOWN" else {}
            return self.respond("UNKNOWN" if status == "UNKNOWN" else "BLOCKED", code, operation=operation,
                                producerPaused=operation != "pause_sql_backups", **extra)
        if self.clock() >= state.lease.expires_at:
            return self.respond("UNKNOWN", "TLS_MAINTENANCE_WINDOW_CLOSED", operation=operation)
        known_next = (reply.get("result") or {}).get("nextEffect")
        next_start = enabled and (known_next or code in NEXT_START)
        return self.respond("IN_PROGRESS", code, operation=operation, nextCommand="START" if next_start else "POLL")

    def settle(self, token, operation):
        state = self.authority.state()
        intent = state.pending
        if intent is None:
            return state
        row = self.read(state, token, operation)
        observed = row and row["observations"].get(intent.action)
        dispatch = row and row["dispatches"].get(intent.action)
        if not observed or not dispatch:
            return state
        evidence = {name: value for name, value in observed.items() if name != "evidenceSha256"}
        proof = observed["evidenceSha256"]
        require(self.b.digest(evidence) == proof and evidence["effectSha256"] == dispatch["effectSha256"] ==
                intent.request_sha256, "MAINTENANCE_RECEIPT_CHANGED")
        result = EffectResult.NOT_APPLIED if row.get("status") == "FAILED" and row.get("code") in {
            "BACKUP_JOB_ACTIVE", "TLS_ISSUANCE_NOT_APPLIED"} else EffectResult.APPLIED
        authority = SqlWriterAuthority(self.store, clock=self.clock, verify_effect=lambda check: result if (
            check.intent, check.token, check.evidence_sha256) == (intent, token, proof) else None)
        return authority.reconcile_effect(token, intent, proof)

    def validate(self, state, token, request, admission, action, target, effect):
        operation = request["operation"]
        row = self.read(state, token, operation)
        require(row and row["admission"] == asdict(admission) and row["request"] == request,
                "TECHNICAL_AUTHORIZATION_CHANGED")
        dispatch = row["dispatches"].get(action)
        writer = state.writer
        require(action in EFFECTS[operation] and dispatch and dispatch["effectSha256"] == effect and
                effect == self.b.digest({"requestSha256": row["requestSha256"], "action": action,
                                         "params": dispatch["params"]}) and
                target.get("instanceId") == writer.instance_id and target.get("dataVolumeId") == writer.data_volume_id and
                target.get("provisioningId") == writer.provisioning_id, "EFFECT_OUTSIDE_AUTHORIZED_TARGET")
        if operation != "renew_sql_tls":
            from producer_steps import command_input

            expected = command_input(admission, request, dispatch["requestedAt"], row["requestSha256"])
        else:
            from tls_steps import command_input, scope_for

            binding = scope_for(request, admission, writer.provisioning_id)
            plan, observations = admission.tls_plan, row["observations"]
            if action == "issue-sql-certificate":
                csr = observations["prepare-sql-csr"]["result"]
                require(dispatch["params"] == {"authorizationRef": request["authorizationRef"],
                                               "commandId": csr["commandId"]}, "TLS_EFFECT_PARAMETERS_CHANGED")
                self.persist_tls_authorization({
                    "schemaVersion": 1, "authorizationRef": request["authorizationRef"],
                    "executionId": token.execution_id, "leaseEpoch": token.version,
                    "activeGeneration": state.generation, "operation": "renew_sql_tls",
                    "requestSha256": row["requestSha256"], "documentName": plan.document_name,
                    "documentVersion": plan.document_version, "scope": binding})
                return
            artifact = None
            if action == "install-sql-certificate":
                issue = observations["issue-sql-certificate"]["result"]
                record = self.tls_transport.receipt(issue["issueRef"])
                require(record and record["bindingSha256"] == self.b.digest(binding), "TLS_ISSUANCE_SCOPE_CHANGED")
                artifact = {key: record[key] for key in ("bindingSha256", "csrSha256", "certificateDer", "rootDer")}
            expected = command_input(plan, binding, row["requestSha256"], "install-tls" if artifact else "prepare-csr",
                                     dispatch["requestedAt"], artifact)
        seconds = dispatch["params"].get("TimeoutSeconds")
        if "TimeoutSeconds" in expected:
            require(type(seconds) is int and expected["TimeoutSeconds"] <= seconds <= min(45, expected["TimeoutSeconds"] + 1),
                    "SSM_EFFECT_TIMEOUT_CHANGED")
            expected["TimeoutSeconds"] = seconds
        require(dispatch["params"] == expected, "EFFECT_PARAMETERS_CHANGED")
