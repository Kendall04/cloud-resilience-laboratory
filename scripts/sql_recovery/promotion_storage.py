"""Storage & TLS operations inside a promotion: runtime activation of the candidate and its first backups."""

from dataclasses import asdict, replace

from .authority import AuthorityConflict, CommitUncertain, EffectIntent, EffectResult, ReplacementTarget, SqlWriterAuthority
from .replacement import PREPARE_INSTANCE
from .replacement_sources import SourceRejected, require, utc


class AdapterStep:
    """One START/POLL operation of the adapter under the promotion's lease, with one permit per effect."""

    operation = mode = success = None

    def generations(self, state):
        raise NotImplementedError

    def target(self, coordinator, context, plan):
        """The writer or candidate this operation acts on."""
        raise NotImplementedError

    def admission(self, coordinator, context, plan, request, binding):
        raise NotImplementedError

    def params(self, admission, request, target, dispatch, row):
        raise NotImplementedError

    def evidence(self, row, key, coordinator):
        raise NotImplementedError

    def __call__(self, coordinator, context, plan, checkpoint, start):
        scope, state, hold, work, facts = context
        replacement, b = coordinator.replacement, coordinator.b
        binding = b.Deployment(**plan["deployment"])
        writer = self.target(coordinator, context, plan)
        operation = self.operation
        query = {"schemaVersion": 1, "command": "POLL", "operation": operation, "incidentId": scope.incident_id,
                 "operationId": b.digest([hold.attempt_id, operation]), "environment": "dev",
                 "attemptId": hold.attempt_id, "leaseEpoch": scope.token.version}
        active, candidate = self.generations(state)
        request = dict(query, command="START", mode=self.mode, activeGeneration=active, candidateGeneration=candidate,
                       bindingRef=hold.binding_digest,
                       authorizationRef=b.digest([query, asdict(writer), facts["fenceSha256"], state.lease.expires_at]),
                       deadlineAt=utc(state.lease.expires_at),
                       input={"instanceId": writer.instance_id, "volumeId": writer.data_volume_id})
        key = b.request_key(query)
        admission = self.admission(coordinator, context, plan, request, binding)

        def admit(proposed):
            require(proposed == request and replacement.verify_incident(scope), "STORAGE_AUTHORIZATION_CHANGED")
            return admission

        def grant(proposed, approved, action, target, effect):
            row = replacement.receipts.read(key)
            try:
                require(proposed == request and approved == admission and row and row["requestSha256"] == b.digest(request),
                        "STORAGE_AUTHORIZATION_CHANGED")
                dispatch = row["dispatches"][action]
                params = self.params(admission, request, target, dispatch, row)
                replacement.match_ssm_timeout(params, dispatch["params"])
                require(action == work.step and target.get("instanceId") == writer.instance_id and
                        target.get("dataVolumeId") == writer.data_volume_id and
                        target.get("provisioningId") == writer.provisioning_id and
                        target.get("rootVolumeId") == writer.root_volume_id and
                        target.get("availabilityZone") == writer.availability_zone and params == dispatch["params"] and
                        effect == dispatch["effectSha256"] == b.digest(
                            {"requestSha256": row["requestSha256"], "action": action, "params": params}),
                        "STORAGE_EFFECT_CHANGED")
                current = coordinator.authority.state()
                require(current == state and replacement.verify_incident(scope), "STORAGE_AUTHORITY_CHANGED")
                last = state.last_effect
                require(not last or last.intent.request_sha256 != effect, "STORAGE_EFFECT_ALREADY_DISPATCHED")
                sequence = last.intent.sequence + 1 if last and last.authority_version == scope.token.version else 1
                intent = EffectIntent(sequence, action, ReplacementTarget(
                    key, request["authorizationRef"], hold.attempt_id, binding.availability_zone_id, target,
                    writer.instance_id, writer.data_volume_id), state.generation, effect)
                try:
                    coordinator.authority.begin_effect(scope.token, intent)
                except AuthorityConflict as error:
                    # A refusal after the intent was recorded is not a denial: the adapter must keep its
                    # dispatch record so the pending effect stays reconcilable, as in replacement.
                    if isinstance(error, CommitUncertain) or coordinator.authority.state().pending == intent:
                        raise CommitUncertain("Storage dispatch permission was not acknowledged") from None
                    raise
            except CommitUncertain:
                raise
            except (AuthorityConflict, SourceRejected):
                return False
            return True

        adapter = b.RecoveryAdapter(coordinator.port.sources.cloud, replacement.receipts, admit, grant,
                                    clock=coordinator.clock)
        reply = adapter.invoke(request if start and state.pending is None else query)
        state = coordinator.authority.state()
        row = replacement.receipts.read(key)
        if state.pending and row and (observed := row["observations"].get(work.step)):
            intent = state.pending
            proof = observed["evidenceSha256"]
            evidence = {name: value for name, value in observed.items() if name != "evidenceSha256"}
            require(intent.target.operation_key == key and intent.target.authorization_ref == request["authorizationRef"] and
                    row["request"] == request and observed["effectSha256"] == intent.request_sha256 and b.digest(evidence) == proof,
                    "STORAGE_RECEIPT_CHANGED")
            authority = SqlWriterAuthority(coordinator.authority.store, clock=coordinator.clock,
                verify_effect=lambda check: EffectResult.APPLIED if (check.intent, check.token, check.evidence_sha256) ==
                (intent, scope.token, proof) else None)
            state = authority.reconcile_effect(scope.token, intent, proof)
        if row and row.get("code") == self.success and not state.pending:
            return coordinator.advance((scope, state, state.replacement, work, facts), self.evidence(row, key, coordinator))
        if reply["status"] == "FAILED" and not state.pending:
            return coordinator.response(scope, "FAILED", reply["code"], step=work.step)
        if reply["status"] == "BLOCKED" and reply["code"] != "OPERATION_NOT_RECORDED" and not state.pending:
            return coordinator.response(scope, "BLOCKED", reply["code"], step=work.step)
        next_start = not state.pending and reply["code"] in {"OPERATION_NOT_RECORDED", "EFFECT_REQUIRES_START"}
        return coordinator.wait(scope, work.step, pending=not next_start)


class RuntimeActivationPromotion(AdapterStep):
    """Enable the candidate's runtime login before its generation is committed (RECOVER)."""

    operation, mode, success = "activate_sql_runtime", "RECOVER", "SQL_RUNTIME_ACTIVATED"

    def __init__(self, runtime_secret):
        require(isinstance(runtime_secret, dict) and set(runtime_secret) == {"secretArn", "versionId"},
                "RUNTIME_SECRET_BINDING_UNAVAILABLE")
        self.runtime_secret = runtime_secret

    def generations(self, state):
        return state.generation, state.generation + 1

    def target(self, coordinator, context, plan):
        return context[3].candidate

    def admission(self, coordinator, context, plan, request, binding):
        scope, state, hold, _, facts = context
        replacement = coordinator.replacement
        launch = replacement.confirmed(scope, hold, PREPARE_INSTANCE)
        # Re-derive the fence with the termination time the fence step used: the plan's, or the one that step
        # recorded. A promotion fenced before fenceTerminalAt existed falls back to fencedAtEpoch.
        pinned = plan if "terminal_at" in plan else {
            **plan, "terminal_at": facts.get("fenceTerminalAt", facts["fencedAtEpoch"])}
        fence = replacement.fence(scope, state, hold, pinned, binding, launch)
        require(fence is not None and coordinator.b.digest(asdict(fence)) == facts["fenceSha256"],
                "PROMOTION_FENCE_CHANGED")
        base = replacement.admission(scope, state, hold, pinned, request)
        reservation = "sql-promotion#" + coordinator.b.digest([hold.attempt_id, scope.token.version, facts["fenceSha256"]])
        return replace(base, deployment=binding, lease_expires_at=state.lease.expires_at, fence=fence,
                       activation=coordinator.b.RuntimeActivation(reservation, self.runtime_secret))

    def params(self, admission, request, target, dispatch, row):
        from runtime_steps import command_input

        return command_input(admission, request, target, self.operation, dispatch["requestedAt"], row["requestSha256"])

    def evidence(self, row, key, coordinator):
        return {"activationReceipt": key, "runtimeActivatedAt": row["result"]["activatedAt"],
                "runtimeSecretVersionId": row["result"]["runtimeSecretVersionId"]}


class BackupPromotion(AdapterStep):
    """Start the producer on the committed writer and confirm its first backup (MAINTENANCE)."""

    operation, mode, success = "start_sql_backups", "MAINTENANCE", "FIRST_BACKUP_VERIFIED"

    def generations(self, state):
        return state.generation, state.generation

    def target(self, coordinator, context, plan):
        return context[1].writer

    def admission(self, coordinator, context, plan, request, binding):
        scope, state, _, _, facts = context
        origin = coordinator.port.sources.origin(state, binding)
        return coordinator.b.Admission(scope.execution_id, state.lease.expires_at, binding, origin,
            public_backup_config=coordinator.port.sources.settings["public_backup_config"],
            producer=coordinator.b.BackupProducer(facts["fenceSha256"], utc(state.activated_at)))

    def params(self, admission, request, target, dispatch, row):
        from backup_steps import command_input

        return command_input(admission, request, dispatch["requestedAt"], row["requestSha256"])

    def evidence(self, row, key, coordinator):
        point = row["result"]["recoveryPoint"]
        return {"backupReceipt": key, "backupVersion": point["backupVersion"],
                "backupAtEpoch": int(coordinator.clock())}
