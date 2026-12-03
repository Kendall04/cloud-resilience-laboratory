"""Coordinate an isolated replacement through the Storage & TLS START/POLL port."""

from dataclasses import asdict
import json

from .authority import (
    AuthorityConflict, CommitUncertain, EffectIntent, EffectResult, ReplacementHold,
    ReplacementTarget, SqlWriterAuthority, WriterIdentity,
)
from .replacement_sources import SourceRejected, require, utc


PREPARE_INSTANCE = "prepare_sql_instance"
PREPARE_VOLUME = "prepare_recovery_volume"
PROVISION_TLS = "provision_sql_tls"
RECOVER_DATABASE = "recover_database"
SUCCESS = {PREPARE_INSTANCE: "SQL_INSTANCE_PREPARED", PREPARE_VOLUME: "VOLUME_MOUNTED",
           PROVISION_TLS: "TLS_INSTALLED", RECOVER_DATABASE: "SQL_DATABASE_VERIFIED"}
OPERATIONS = tuple(SUCCESS)
NEW_EFFECT = {"EFFECT_REQUIRES_START", "ORIGINAL_ATTACHMENT_VERIFIED", "SNAPSHOT_VOLUME_VERIFIED",
              "SNAPSHOT_ATTACHMENT_VERIFIED", "BACKUP_VOLUME_VERIFIED", "BACKUP_ATTACHMENT_VERIFIED",
              "TLS_CSR_VERIFIED", "TLS_CERTIFICATE_ISSUED"}
WINDOW_SECONDS = 1500
RETIRE_SELECTOR = "retire-dlm-source-selector"


def recovery_point(plan):
    reserved = plan["deadline"] - WINDOW_SECONDS
    captured = plan.get("recovery_at")
    return {"kind": plan["kind"], "capturedAt": utc(captured) if captured is not None else None,
            "ageSecondsAtSelection": max(0, int(reserved - captured)) if captured is not None else None}


class ReplacementCoordinator:
    def __init__(self, store, receipts, sources, binding_digest, clock, *, verify_incident,
                 tls_transport=None, persist_tls_authorization=None):
        self.store, self.receipts, self.sources = store, receipts, sources
        self.b = sources.adapter
        self.binding_digest, self.clock = binding_digest, clock
        self.verify_incident = verify_incident
        self.tls_transport, self.persist_tls_authorization = tls_transport, persist_tls_authorization
        self.unavailable_sources = [] if sources.settings.get("s3_enabled") is True else ["S3_BACKUP"]
        self.authority = SqlWriterAuthority(store, clock=clock)

    def reply(self, scope, status, code, **fields):
        return {"schema": "sql-replacement.v1", "incidentId": scope.incident_id,
                "status": status, "code": code, **fields}

    def open(self, scope):
        require(self.verify_incident(scope), "INCIDENT_CLAIM_UNVERIFIED")
        state = self.authority.state()
        if state.replacement and state.lease and state.lease.token == scope.token:
            _, hold, plan = self.owned(scope, state)
            return self.reply(scope, "READY", "RESERVATION_CONFIRMED", **self.milestones(scope, hold, plan))
        require(scope.matches(state) and state.authority_version == scope.expected_version and
                self.clock() < scope.dispatch_before, "REPLACEMENT_SCOPE_STALE")
        require(state.replacement is None and state.pending is None and
                (state.lease is None or self.clock() >= state.lease.expires_at), "WRITER_BUSY")
        plan = self.sources.plan(state, scope.strategy == "evaluateReplacement")
        if plan is None:
            return self.reply(scope, "BLOCKED", "NO_ADMISSIBLE_RECOVERY_POINT", unavailableSources=self.unavailable_sources)
        require(self.clock() < scope.dispatch_before, "REPLACEMENT_SCOPE_STALE")
        plan["deadline"] = int(self.clock()) + WINDOW_SECONDS
        attempt = self.b.digest([scope.incident_id, scope.token.version, asdict(scope.writer), self.binding_digest])
        hold = ReplacementHold(scope.incident_id, attempt, self.binding_digest, self.b.canonical(plan))
        self.authority.reserve_replacement(state, scope.token, hold, plan["deadline"])
        return self.reply(scope, "READY", "RESERVATION_CONFIRMED", **self.milestones(scope, hold, plan),
                          unavailableSources=self.unavailable_sources)

    def milestones(self, scope, hold, plan):
        return {"source": plan["kind"], "attemptId": hold.attempt_id, "reservedAtEpoch": plan["deadline"] - WINDOW_SECONDS,
                "recoveryPoint": recovery_point(plan),
                "receiptKeys": {operation: self.b.request_key(self.envelope(scope, hold, operation))
                                for operation in OPERATIONS}}

    def owned(self, scope, state=None):
        state = self.authority.state() if state is None else state
        hold, lease = state.replacement, state.lease
        require(scope.matches(state) and hold and lease and lease.token == scope.token and
                hold.incident_id == scope.incident_id and hold.binding_digest == self.binding_digest,
                "REPLACEMENT_AUTHORITY_CHANGED")
        return state, hold, json.loads(hold.plan)

    def envelope(self, scope, hold, operation):
        require(operation in OPERATIONS, "REPLACEMENT_OPERATION_INVALID")
        return {"schemaVersion": 1, "command": "POLL", "operation": operation,
                "operationId": self.b.digest([hold.attempt_id, operation]), "incidentId": scope.incident_id,
                "environment": "dev", "attemptId": hold.attempt_id, "leaseEpoch": scope.token.version}

    def read(self, scope, hold, operation):
        query = self.envelope(scope, hold, operation)
        row = self.receipts.read(self.b.request_key(query))
        if row is not None:
            request = row["request"]
            require(all(request.get(key) == value for key, value in query.items() if key != "command") and
                    row["requestSha256"] == self.b.digest(request), "TECHNICAL_RECEIPT_SCOPE_CHANGED")
        return row

    def confirmed(self, scope, hold, operation):
        row = self.read(scope, hold, operation)
        require(row and row.get("status") == "SUCCEEDED" and row.get("code") == SUCCESS[operation],
                "TECHNICAL_PREREQUISITE_UNVERIFIED")
        return row["result"]

    def start_request(self, scope, hold, plan, operation):
        request = self.envelope(scope, hold, operation)
        target_zone = plan["deployment"]["availability_zone_id"]
        inputs = {"targetAzId": target_zone}
        if operation != PREPARE_INSTANCE:
            candidate = self.confirmed(scope, hold, PREPARE_INSTANCE)
            ref = (plan["snapshot"] or plan["backup"] or plan["origin"])["source_ref"]
            inputs.update(instanceId=candidate["instanceId"], selectedSource={"kind": plan["kind"], "sourceRef": ref})
        if operation in {PROVISION_TLS, RECOVER_DATABASE}:
            inputs.pop("targetAzId")
            inputs["volumeId"] = self.confirmed(scope, hold, PREPARE_VOLUME)["volumeId"]
        if operation == PROVISION_TLS:
            inputs.pop("selectedSource")
        authorization = self.b.digest([request, inputs, scope.execution_id, scope.generation,
                                       scope.token.version, hold.binding_digest, plan["deadline"]])
        return dict(request, command="START", mode="RECOVER", activeGeneration=scope.generation,
                    candidateGeneration=scope.generation + 1, bindingRef=hold.binding_digest,
                    authorizationRef=authorization, deadlineAt=utc(plan["deadline"]), input=inputs)

    def fence(self, scope, state, hold, plan, binding, candidate):
        witness = state.retention
        # A termination observed once is final, and EC2 stops listing the instance about an hour later: a plan that
        # recorded its termination (and a promotion re-deriving the fence it stored) never reads EC2 again.
        terminal_at = plan.get("terminal_at")
        if terminal_at is None:
            terminal_at = self.sources.termination(state, binding)
            if terminal_at is None:
                return None
        if terminal_at <= witness.observed_at:
            return None
        values = [binding.account_id, binding.region, scope.incident_id, hold.attempt_id, scope.token.version,
                  state.writer.instance_id, state.writer.root_volume_id, state.writer.data_volume_id,
                  candidate["instanceId"], state.generation, False, True, utc(witness.observed_at), utc(terminal_at)]
        return self.b.Fence(self.b.digest(values), *values)

    def admission(self, scope, state, hold, plan, request):
        operation = request["operation"]
        binding = self.b.Deployment(**plan["deployment"])
        origin = self.b.WriterOrigin(**plan["origin"])
        snapshot = self.b.SnapshotSelection(**plan["snapshot"]) if plan["snapshot"] else None
        backup = self.b.BackupSelection(**plan["backup"]) if plan["backup"] else None
        candidate = None if operation == PREPARE_INSTANCE else self.confirmed(scope, hold, PREPARE_INSTANCE)
        fence = self.fence(scope, state, hold, plan, binding, candidate) if candidate and not (snapshot or backup) else None
        require(snapshot or backup or not candidate or fence, "SOURCE_FENCE_UNVERIFIED")
        tls, tls_plan = None, None
        if operation == PROVISION_TLS:
            tls_plan = self.b.TlsPlan(**self.sources.settings["tls_plan"])
        if operation == RECOVER_DATABASE:
            issued = self.confirmed(scope, hold, PROVISION_TLS)
            require(self.b.epoch(issued["issuedNotAfter"]) > self.clock(), "CANDIDATE_CERTIFICATE_EXPIRED")
            ref = self.b.request_key(self.envelope(scope, hold, PROVISION_TLS))
            tls = self.b.TlsHandoff(ref, issued["instanceId"], issued["volumeId"], issued["caDerSha256"])
        return self.b.Admission(scope.execution_id, plan["deadline"], binding, origin, fence, tls,
                                self.sources.settings["public_backup_config"], snapshot, tls_plan=tls_plan,
                                probe_secret=self.sources.settings.get("probe_secret"), backup=backup)

    def grant(self, scope, firmware, request, admission, action, target, effect):
        state, hold, plan = self.owned(scope)
        operation = request["operation"]
        require(request == self.start_request(scope, hold, plan, operation) and
                self.clock() < plan["deadline"] and self.verify_incident(scope), "OPERATION_AUTHORIZATION_STALE")
        row = self.read(scope, hold, operation)
        require(row and row["admission"] == asdict(admission) and row["request"] == request,
                "TECHNICAL_AUTHORIZATION_CHANGED")
        dispatch = row["dispatches"].get(action)
        require(dispatch and dispatch["effectSha256"] == effect and effect == self.b.digest(
            {"requestSha256": row["requestSha256"], "action": action, "params": dispatch["params"]}),
            "EFFECT_PARAMETERS_UNAUTHENTICATED")
        projection = self.validate_effect(scope, hold, plan, firmware, request, admission, row, action, target, dispatch)
        if projection:
            self.persist_tls_authorization(projection)
        last = state.last_effect
        require(not last or last.authority_version != scope.token.version or last.intent.request_sha256 != effect,
                "EFFECT_ALREADY_RECONCILED")
        sequence = last.intent.sequence + 1 if last and last.authority_version == scope.token.version else 1
        intent_target = ReplacementTarget(self.b.request_key(request), request["authorizationRef"], hold.attempt_id,
                                          admission.deployment.availability_zone_id, target,
                                          target.get("instanceId"), target.get("dataVolumeId") if "instanceId" in target else None)
        intent = EffectIntent(sequence, action, intent_target, scope.generation, effect)
        try:
            self.authority.begin_effect(scope.token, intent)
        except AuthorityConflict as error:
            if isinstance(error, CommitUncertain) or self.authority.state().pending == intent:
                raise CommitUncertain("Dispatch permission was not acknowledged") from None
            raise
        return True

    def validate_effect(self, scope, hold, plan, firmware, request, admission, row, action, target, dispatch):
        cloud = self.sources.cloud
        binding, origin = admission.deployment, admission.origin
        operation = request["operation"]
        if operation == PREPARE_INSTANCE:
            token = self.b.digest({"slot": self.b.request_key(request), "binding": asdict(binding),
                                   "source": origin.instance_id, "generation": scope.generation + 1})
            expected = {"sourceInstanceId": origin.instance_id, "sourceRootVolumeId": origin.root_volume_id,
                        "sourceProvisioningId": origin.provisioning_id, "dataVolumeId": origin.data_volume_id,
                        "availabilityZoneId": binding.availability_zone_id, "provisioningId": hold.attempt_id,
                        "launchClientToken": token}
            require(action == "launch-sql-candidate" and target == expected and
                    dispatch["params"] == cloud.launch_input(binding, token, hold.attempt_id),
                    "LAUNCH_OUTSIDE_AUTHORIZED_TARGET")
            return
        candidate = self.confirmed(scope, hold, PREPARE_INSTANCE)
        if operation == PROVISION_TLS:
            return self.validate_tls_effect(scope, request, admission, row, candidate, action, target, dispatch)
        label = admission.label
        volume = origin.data_volume_id
        if admission.created_volume and action == f"create-{label}-volume" and operation == PREPARE_VOLUME:
            params = firmware.volume_parameters(request, admission, candidate)
            expected = self.b.candidate_target(candidate, volume)
            expected["sourceVolumeId"] = expected.pop("dataVolumeId")
            expected["volumeProvisioningId"] = params["ClientToken"]
            if admission.snapshot:
                expected["snapshotId"] = admission.snapshot.snapshot_id
            else:
                point = admission.backup
                expected.update(sourceVolumeId=point.writer_data_volume_id, sourceGeneration=point.writer_generation,
                                manifestKey=point.manifest_key, manifestVersion=point.manifest_version)
        else:
            if admission.created_volume:
                volume_row = row if operation == PREPARE_VOLUME else self.read(scope, hold, PREPARE_VOLUME)
                volume = volume_row["observations"][f"create-{label}-volume"]["result"]["volumeId"]
            expected = self.b.candidate_target(candidate, volume)
            if operation == PREPARE_VOLUME and action == f"attach-{label}-volume":
                params = {"InstanceId": candidate["instanceId"], "VolumeId": volume, "Device": self.b.DATA_DEVICE}
            else:
                mount = operation == PREPARE_VOLUME
                require(action == (f"mount-{label}-volume" if mount else f"recover-{label}-database"),
                        "EFFECT_NOT_ALLOWED_FOR_OPERATION")
                command = "prepare-storage" if mount else "recover-database"
                params = cloud.command_input(admission, request, candidate["instanceId"], volume, command,
                                             plan["deadline"], dispatch["requestedAt"], row["requestSha256"],
                                             firmware.host_source(row, admission, candidate, volume))
                self.match_ssm_timeout(params, dispatch["params"])
        require(target == expected and dispatch["params"] == params, "EFFECT_OUTSIDE_AUTHORIZED_TARGET")

    @staticmethod
    def match_ssm_timeout(expected, actual):
        # B computes the command before recording its dispatch. Allow the clock to advance one second.
        seconds = actual.get("TimeoutSeconds")
        require(type(seconds) is int and expected["TimeoutSeconds"] <= seconds <= min(45, expected["TimeoutSeconds"] + 1),
                "SSM_EFFECT_TIMEOUT_CHANGED")
        expected["TimeoutSeconds"] = seconds

    def validate_tls_effect(self, scope, request, admission, row, candidate, action, target, dispatch):
        from tls_steps import command_input, scope_for

        volume = request["input"]["volumeId"]
        expected = self.b.candidate_target(candidate, volume)
        expected.pop("launchClientToken")
        require(target == expected, "TLS_EFFECT_OUTSIDE_AUTHORIZED_TARGET")
        binding = scope_for(request, admission, candidate["provisioningId"])
        plan = admission.tls_plan
        observations = row["observations"]
        projection = None
        if action == "issue-sql-certificate":
            csr = observations["prepare-sql-csr"]["result"]
            params = {"authorizationRef": request["authorizationRef"], "commandId": csr["commandId"]}
            projection = {"schemaVersion": 1, "authorizationRef": request["authorizationRef"],
                          "executionId": scope.execution_id, "leaseEpoch": scope.token.version,
                          "activeGeneration": scope.generation, "operation": PROVISION_TLS,
                          "requestSha256": row["requestSha256"], "documentName": plan.document_name,
                          "documentVersion": plan.document_version, "scope": binding}
        else:
            artifact = None
            if action == "install-sql-certificate":
                issue = observations["issue-sql-certificate"]["result"]
                record = self.tls_transport.receipt(issue["issueRef"])
                require(record and record["bindingSha256"] == self.b.digest(binding), "TLS_ISSUANCE_SCOPE_CHANGED")
                artifact = {key: record[key] for key in ("bindingSha256", "csrSha256", "certificateDer", "rootDer")}
            else:
                require(action == "prepare-sql-csr", "TLS_EFFECT_NOT_ALLOWED")
            params = command_input(plan, binding, row["requestSha256"], "install-tls" if artifact else "prepare-csr",
                                   dispatch["requestedAt"], artifact)
            self.match_ssm_timeout(params, dispatch["params"])
        require(dispatch["params"] == params, "TLS_EFFECT_PARAMETERS_CHANGED")
        return projection

    def settle(self, scope, hold, operation, state):
        intent = state.pending
        query = self.envelope(scope, hold, operation)
        if not intent or intent.target.operation_key != self.b.request_key(query):
            return state
        row = self.read(scope, hold, operation)
        if not row or row["request"]["authorizationRef"] != intent.target.authorization_ref:
            return state
        observation = row["observations"].get(intent.action)
        dispatch = row["dispatches"].get(intent.action)
        if not observation or not dispatch:
            return state
        evidence = {key: value for key, value in observation.items() if key != "evidenceSha256"}
        proof = observation["evidenceSha256"]
        require(self.b.digest(evidence) == proof and evidence["action"] == intent.action and
                evidence["effectSha256"] == dispatch["effectSha256"] == intent.request_sha256,
                "TECHNICAL_EFFECT_EVIDENCE_CHANGED")
        result = EffectResult.APPLIED
        if row.get("status") == "FAILED" and row.get("code") == "TLS_ISSUANCE_NOT_APPLIED":
            # No certificate can be issued after the TLS deadline: the issuance is settled as not applied.
            result = EffectResult.NOT_APPLIED
        elif row.get("status") == "FAILED" and row.get("code") not in {
                "SNAPSHOT_VOLUME_CREATION_ERROR", "BACKUP_VOLUME_CREATION_ERROR"}:
            details = evidence["result"]
            rejected_before_restore = row.get("code") in self.b.RESTORE_FAILURES and details.get("commandId") and (
                details.get("sqlIntegrity"), details.get("contentVerification")) == ("NOT_RESTORED", "REJECTED")
            if not (details.get("awsRequestId") or rejected_before_restore):
                return state
            result = EffectResult.NOT_APPLIED

        return self.reconcile(scope, intent, proof, result)

    def reconcile(self, scope, intent, proof, result):
        def verify(check):
            if (check.token, check.intent, check.writer, check.writer_generation, check.evidence_sha256) == (
                    scope.token, intent, scope.writer, scope.generation, proof):
                return result
            return None

        authority = SqlWriterAuthority(self.store, clock=self.clock, verify_effect=verify)
        return authority.reconcile_effect(scope.token, intent, proof)

    def retire_selector(self, scope, state, hold, plan, *, start, enabled):
        operation = PREPARE_VOLUME
        pending = state.pending
        if pending and pending.action != RETIRE_SELECTOR:
            return None
        if self.read(scope, hold, operation):
            return None
        binding = self.b.Deployment(**plan["deployment"])
        launch = self.confirmed(scope, hold, PREPARE_INSTANCE)
        fence = self.fence(scope, state, hold, plan, binding, launch)
        require(fence is not None, "SOURCE_FENCE_UNVERIFIED")
        origin = self.b.WriterOrigin(**plan["origin"])
        value = self.sources.original_selector(state, binding, origin)
        snapshots = self.sources.snapshots
        request = self.start_request(scope, hold, plan, operation)
        target = ReplacementTarget(self.b.request_key(request), request["authorizationRef"], hold.attempt_id,
                                   binding.availability_zone_id, {"dataVolumeId": origin.data_volume_id,
                                   "sourceInstanceId": origin.instance_id, "candidateInstanceId": launch["instanceId"]})
        tags = [{"Key": snapshots.TARGET_TAG, "Value": snapshots.TARGET_VALUE}]
        effect = self.b.digest([asdict(target), asdict(fence), tags])
        if pending:
            require(pending.target == target and pending.request_sha256 == effect, "SELECTOR_INTENT_CHANGED")
            if value is None:
                proof = self.b.digest([effect, "selector-absent", utc(self.clock())])
                self.reconcile(scope, pending, proof, EffectResult.APPLIED)
                return None
        elif value is None:
            return None
        elif start:
            require(self.verify_incident(scope), "INCIDENT_CLAIM_UNVERIFIED")
            last = state.last_effect
            current = last and last.authority_version == scope.token.version
            require(not current or last.intent.action != RETIRE_SELECTOR, "SOURCE_DLM_SELECTOR_REAPPEARED")
            sequence = last.intent.sequence + 1 if current else 1
            intent = EffectIntent(sequence, RETIRE_SELECTOR, target, scope.generation, effect)
            self.authority.begin_effect(scope.token, intent)
            pending = intent
            try:
                self.sources.cloud.ec2.delete_tags(Resources=[origin.data_volume_id], Tags=tags)
            except Exception:
                # A lost acknowledgement is indistinguishable from a successful deletion at dispatch.
                pass
        if self.clock() >= plan["deadline"]:
            return self.reply(scope, "UNKNOWN", "REPLACEMENT_READBACK_DEADLINE", operation=operation)
        return self.reply(scope, "UNKNOWN" if pending else "IN_PROGRESS", "SOURCE_DLM_SELECTOR_RETIREMENT",
                          operation=operation, nextCommand="START" if enabled and not pending else "POLL")

    def checkpoint(self, scope, state, hold, plan):
        if hold.continuation:
            return json.loads(hold.continuation)
        launch = self.confirmed(scope, hold, PREPARE_INSTANCE)
        database = self.confirmed(scope, hold, RECOVER_DATABASE)
        tls = self.confirmed(scope, hold, PROVISION_TLS)
        candidate = WriterIdentity(launch["instanceId"], launch["availabilityZone"], launch["provisioningId"],
                                   launch["rootVolumeId"], database["volumeId"])
        binding = self.b.Deployment(**plan["deployment"])
        origin = self.b.WriterOrigin(**plan["origin"])
        self.sources.cloud.scope(binding)
        current = self.sources.cloud.candidate(binding, origin, launch["launchClientToken"],
                                               launch["provisioningId"], launch["instanceId"])
        disk = self.sources.cloud.disk(candidate.data_volume_id)
        require(current and current["rootVolumeId"] == candidate.root_volume_id and disk and
                self.sources.cloud.attachment(disk, current) == "attached", "CANDIDATE_READBACK_CHANGED")
        try:
            isolation = self.fence(scope, state, hold, plan, binding, launch)
        except (SourceRejected, self.b.Rejected, self.b.Unavailable):
            isolation = None
        continuation = {"schema": "sql-replacement-continuation.v1", "incidentId": scope.incident_id,
                        "attemptId": hold.attempt_id, "authorityVersion": scope.token.version,
                        "writerGeneration": scope.generation, "candidateGeneration": scope.generation + 1,
                        "candidate": asdict(candidate), "candidateZoneId": binding.availability_zone_id,
                        "sourceKind": plan["kind"], "sourcePoint": plan["snapshot"] or plan["backup"],
                        "fence": asdict(isolation) if isolation else None, "bindingRef": hold.binding_digest,
                        "databaseEvidence": database["evidenceSha256"], "certificateSha256": tls["certificateSha256"],
                        "promotionBlocked": "SOURCE_FENCE_UNVERIFIED" if isolation is None else None,
                        "receiptKeys": {op: self.b.request_key(self.envelope(scope, hold, op)) for op in OPERATIONS}}
        self.authority.replacement_checkpoint(scope.token, hold, self.b.canonical(continuation))
        return continuation

    def invoke(self, scope, operation, command, *, enabled):
        state, hold, plan = self.owned(scope)
        query = self.envelope(scope, hold, operation)
        require(command in {"START", "POLL"}, "REPLACEMENT_COMMAND_INVALID")
        can_start = enabled and self.clock() < plan["deadline"] and state.pending is None and not hold.continuation
        start = command == "START" and can_start
        if operation == PREPARE_VOLUME and plan["kind"] == "ORIGINAL_VOLUME":
            selector = self.retire_selector(scope, state, hold, plan, start=start, enabled=enabled)
            if selector:
                return selector
            state, hold, plan = self.owned(scope)
        firmware = self.b.RecoveryAdapter(self.sources.cloud, self.receipts, lambda request: decide(request),
                                          lambda *args: grant(*args), tls=self.tls_transport, clock=self.clock)

        def decide(request):
            try:
                current, active, fresh_plan = self.owned(scope)
                require(active == hold and current.pending is None and
                        request == self.start_request(scope, active, fresh_plan, operation),
                        "OPERATION_AUTHORIZATION_CHANGED")
                return self.admission(scope, current, active, fresh_plan, request)
            except SourceRejected as error:
                raise self.b.Rejected(str(error)) from None

        def grant(*args):
            try:
                return self.grant(scope, firmware, *args)
            except CommitUncertain:
                raise
            except (AuthorityConflict, SourceRejected):
                return False

        if start:
            query = self.start_request(scope, hold, plan, operation)
            if operation == PROVISION_TLS and self.tls_transport is None:
                launch = self.confirmed(scope, hold, PREPARE_INSTANCE)
                data_volume = self.confirmed(scope, hold, PREPARE_VOLUME)["volumeId"]
                candidate = WriterIdentity(launch["instanceId"], launch["availabilityZone"],
                                           launch["provisioningId"], launch["rootVolumeId"], data_volume)
                return self.reply(scope, "BLOCKED", "CANDIDATE_AWAITING_TLS", operation=operation,
                                  candidate=asdict(candidate), **self.milestones(scope, hold, plan),
                                  unavailableSources=self.unavailable_sources)

        result = firmware.invoke(query)
        state, hold, plan = self.owned(scope)
        state = self.settle(scope, hold, operation, state)
        status, code = result["status"], result["code"]
        if state.pending:
            status = "UNKNOWN"
        public = {"operation": operation, **self.milestones(scope, hold, plan),
                  "unavailableSources": self.unavailable_sources}
        if status == "SUCCEEDED" and operation == RECOVER_DATABASE:
            public["continuation"] = self.checkpoint(scope, state, hold, plan)
            status, code = "CANDIDATE_READY", "CANDIDATE_AWAITING_PROMOTION"
        elif status in {"BLOCKED", "FAILED"} and operation == PREPARE_INSTANCE and code != "OPERATION_NOT_RECORDED":
            self.authority.abandon_unlaunched_replacement(scope.token, hold)
        elif status in {"UNKNOWN", "IN_PROGRESS"} or code == "OPERATION_NOT_RECORDED":
            if self.clock() >= plan["deadline"]:
                status, code = "UNKNOWN", "REPLACEMENT_READBACK_DEADLINE"
            else:
                known_next = code in NEW_EFFECT and (result.get("result") or {}).get("nextEffect")
                next_start = enabled and not state.pending and (known_next or code == "OPERATION_NOT_RECORDED")
                public["nextCommand"] = "START" if next_start else "POLL"
                if code == "OPERATION_NOT_RECORDED":
                    status = "IN_PROGRESS"
        return self.reply(scope, status, code, **public)
