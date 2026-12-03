"""Continue a recovered candidate without replaying its bootstrap or changing its identity."""

from dataclasses import asdict, replace
import json

from .authority import EffectIntent, EffectResult, PROMOTION_STEPS, Promotion, ReplacementTarget, SqlWriterAuthority, WriterIdentity
from .promotion_aws import address, tags
from .replacement import PREPARE_INSTANCE, PROVISION_TLS, RECOVER_DATABASE
from .replacement_sources import require


WINDOW_SECONDS = 1200
POST_COMMIT = frozenset(PROMOTION_STEPS[PROMOTION_STEPS.index("verify-ecs"):])


class PromotionCoordinator:
    def __init__(self, replacement, port):
        self.replacement, self.port = replacement, port
        self.authority, self.clock, self.b = replacement.authority, replacement.clock, replacement.b

    def response(self, scope, status, code, **values):
        return self.replacement.reply(scope, status, code, **values)

    def run(self, scope, command, *, enabled):
        require(command in {"START", "POLL"}, "PROMOTION_COMMAND_INVALID")
        state = self.authority.state()
        if state.last_promotion:
            receipt = json.loads(state.last_promotion)
            if (receipt["incidentId"], receipt["executionId"], receipt["authorityVersion"], receipt["generation"]) == (
                    scope.incident_id, scope.execution_id, scope.token.version, state.generation) and (
                    WriterIdentity(**receipt["candidate"]) == state.writer):
                return self.response(scope, "PROMOTED", "WRITER_PROMOTION_VERIFIED", receipt=receipt)
        hold, lease = state.replacement, state.lease
        require(hold and hold.continuation and lease and lease.token == scope.token and
                (hold.incident_id, hold.binding_digest) == (scope.incident_id, self.replacement.binding_digest),
                "PROMOTION_CONTINUATION_CHANGED")
        checkpoint = json.loads(hold.continuation)
        # An abandoned partial candidate keeps the hold only until it is retired; it is never promoted.
        require(checkpoint.get("schema") != "sql-replacement-abandoned.v1", "CANDIDATE_ABANDONED")
        candidate = WriterIdentity(**checkpoint["candidate"])
        if not hold.promotion:
            require(scope.matches(state) and state.pending is None and
                    (checkpoint["authorityVersion"], checkpoint["writerGeneration"], checkpoint["attemptId"]) ==
                    (scope.token.version, scope.generation, hold.attempt_id), "PROMOTION_CHECKPOINT_CHANGED")
            if not enabled:
                return self.response(scope, "BLOCKED", "PROMOTION_DISABLED")
            if not self.port.activation:
                return self.response(scope, "BLOCKED", "STORAGE_RUNTIME_ACTIVATION_UNAVAILABLE")
            if not self.port.backups:
                return self.response(scope, "BLOCKED", "STORAGE_BACKUP_ADAPTER_UNAVAILABLE")
            if command == "POLL":
                return self.response(scope, "IN_PROGRESS", "PROMOTION_NOT_RESERVED", nextCommand="START")
            unfenced = self.unfenced(scope, state, hold, checkpoint)
            if unfenced:
                # Nothing is reserved: the candidate stays awaiting promotion and can be discarded or retired.
                return self.response(scope, "BLOCKED", unfenced)
            require(self.replacement.verify_incident(scope), "PROMOTION_INCIDENT_UNVERIFIED")
            promotion = Promotion(scope.writer, scope.generation, candidate, "fence-source", "{}")
            self.authority.reserve_promotion(state, scope.token, promotion, int(self.clock()) + WINDOW_SECONDS)
            return self.response(scope, "IN_PROGRESS", "PROMOTION_RESERVED", nextCommand="START")

        work = hold.promotion
        writer, generation = (candidate, scope.generation + 1) if work.step in POST_COMMIT else (scope.writer, scope.generation)
        require((work.source, work.source_generation, work.candidate) == (scope.writer, scope.generation, candidate)
                and (state.writer, state.generation) == (writer, generation), "PROMOTION_WRITER_CHANGED")
        facts = json.loads(work.evidence)
        plan = json.loads(hold.plan)
        context = (scope, state, hold, work, facts)
        if work.step == "complete":
            result = {"incidentId": scope.incident_id, "executionId": scope.execution_id, "authorityVersion": scope.token.version,
                      "generation": state.generation, "candidate": asdict(candidate), "attemptId": hold.attempt_id,
                      "completedAtEpoch": int(self.clock()), "evidence": facts}
            self.authority.finish_promotion(state, scope.token, self.b.canonical(result))
            return self.response(scope, "PROMOTED", "WRITER_PROMOTION_VERIFIED", receipt=result)

        start = command == "START" and enabled and self.clock() < lease.expires_at
        if command == "START" and state.pending is None and not start:
            return self.response(scope, "BLOCKED", "PROMOTION_MUTATION_WINDOW_CLOSED", step=work.step)
        binding = self.b.Deployment(**plan["deployment"])
        launch = self.replacement.confirmed(scope, hold, PREPARE_INSTANCE)
        if work.step == "fence-source":
            return self.fence(context, plan, checkpoint, binding, launch, start)
        if work.step == "verify-recovery-point":
            return self.verify_candidate(context, plan, checkpoint, binding, launch)
        if work.step == "connect-sql-runtime":
            prior = state.last_effect and state.last_effect.intent.action == work.step
            known = self.port.candidate(state, checkpoint, binding, launch, connected=None if state.pending or prior else False)
            require(known["address"] == facts["address"], "PROMOTION_CANDIDATE_ADDRESS_CHANGED")
            params = {"groups": known["expectedGroups"], "address": known["address"]}
            return self.effect(context, start, known["interfaceId"], params,
                               # The response is a document, not a dispatch identity: only readback settles it.
                               lambda: self.port.ec2.modify_network_interface_attribute(
                                   NetworkInterfaceId=known["interfaceId"], Groups=known["expectedGroups"]) and None,
                               {"networkAtEpoch": int(self.clock())} if known["groups"] == known["expectedGroups"] else None)
        if work.step == "publish-sql-writer":
            return self.publish(context, checkpoint, binding, launch, start)
        if work.step == "commit-writer":
            fence = facts["fenceSha256"]
            self.port.candidate(state, checkpoint, binding, launch, connected=True)
            require(self.port.record(binding)["ResourceRecords"] == [{"Value": facts["address"]}],
                    "PROMOTION_DNS_DIVERGED")
            verify = SqlWriterAuthority(self.authority.store, clock=self.clock, verify_fence=lambda check:
                (check.token, check.source, check.source_generation, check.candidate, check.evidence_sha256) ==
                (scope.token, work.source, work.source_generation, work.candidate, fence))
            return self.advance(context, {"committedAtEpoch": int(self.clock())}, authority=verify, commit_fence=fence)
        if work.step in {"verify-ecs", "confirm-ecs"}:
            return self.verify_ecs(context, checkpoint, binding, launch)
        if work.step in {"retire-old-dlm", "select-backup-volume"}:
            return self.snapshot_selection(context, binding, start)
        technical = self.port.activation if work.step == "activate-sql-runtime" else self.port.backups
        require(technical is not None, "PROMOTION_TECHNICAL_BINDING_UNAVAILABLE")
        return technical(self, context, plan, checkpoint, start)

    def advance(self, context, updates, *, authority=None, **changes):
        scope, state, _, work, facts = context
        step = PROMOTION_STEPS[PROMOTION_STEPS.index(work.step) + 1]
        evolved = replace(work, step=step, evidence=self.b.canonical(facts | updates))
        (authority or self.authority).update_promotion(state, scope.token, evolved, **changes)
        return self.response(scope, "IN_PROGRESS", "PROMOTION_STEP_VERIFIED", step=step, nextCommand="START")

    def wait(self, scope, step, *, pending):
        return self.response(scope, "UNKNOWN" if pending else "IN_PROGRESS", "PROMOTION_READBACK_REQUIRED",
                             step=step, nextCommand="POLL" if pending else "START")

    def effect(self, context, start, resource_id, parameters, dispatch, observed, *, before_advance=None):
        scope, state, hold, work, _ = context
        step = work.step
        # The operation key excludes mutable responses and is permanently bound to the candidate attempt.
        key = self.b.digest([hold.attempt_id, step, scope.token.version])
        request_sha = self.b.digest([key, resource_id, parameters])
        intent = state.pending
        if intent:
            require(intent.target.operation_key == "sql-operation#" + key and intent.action == step and
                    intent.target.resources == {"resourceId": resource_id} and
                    (step == "fence-source" or intent.request_sha256 == request_sha),
                    "PROMOTION_PENDING_EFFECT_CHANGED")
            if observed is None:
                return self.wait(scope, step, pending=True)
            proof = self.b.digest([intent.request_sha256, observed])
            authority = SqlWriterAuthority(self.authority.store, clock=self.clock,
                verify_effect=lambda check: EffectResult.APPLIED if (check.intent, check.token, check.evidence_sha256) ==
                (intent, scope.token, proof) else None)
            state = authority.reconcile_effect(scope.token, intent, proof)
            context = (scope, state, state.replacement, work, context[4])
        last = state.last_effect
        settled = last and last.authority_version == scope.token.version and last.intent.action == step
        if settled:
            require(observed is not None and last.result == EffectResult.APPLIED and
                    (step == "fence-source" or last.intent.request_sha256 == request_sha), "PROMOTION_EFFECT_READBACK_DIVERGED")
        if observed is not None:
            changes = before_advance(state) if before_advance else {}
            return self.advance(context, observed, **changes)
        if not start:
            return self.wait(scope, step, pending=False)
        require(self.replacement.verify_incident(scope), "PROMOTION_INCIDENT_UNVERIFIED")
        sequence = last.intent.sequence + 1 if last and last.authority_version == scope.token.version else 1
        target = ReplacementTarget("sql-operation#" + key, key, hold.attempt_id,
                                   json.loads(hold.continuation)["candidateZoneId"], {"resourceId": resource_id})
        intent = EffectIntent(sequence, step, target, state.generation, request_sha)
        self.authority.begin_effect(scope.token, intent)
        try:
            remote = dispatch()
        except Exception:
            # Once permitted, only readback can settle this effect.
            remote = None
        if remote:
            self.authority.record_dispatch(scope.token, intent, remote)
        return self.wait(scope, step, pending=True)

    def unfenced(self, scope, state, hold, checkpoint):
        """Why the source cannot be fenced now, or None: a stored fence, an observed termination or a retirement."""
        if checkpoint.get("fence"):
            return None
        plan = json.loads(hold.plan)
        binding = self.b.Deployment(**plan["deployment"])
        launch = self.replacement.confirmed(scope, hold, PREPARE_INSTANCE)
        if self.replacement.fence(scope, state, hold, plan, binding, launch) is not None:
            return None
        if scope.strategy != "evaluateRetiredWriter":
            return "SOURCE_FENCE_UNVERIFIED"
        return None if self.port.retirement(state, binding) is not None else "SOURCE_TERMINATION_NOT_AUTHORIZED"

    def fence(self, context, plan, checkpoint, binding, launch, start):
        scope, state, hold, work, _ = context
        fence = self.replacement.fence(scope, state, hold, plan, binding, launch)
        if fence is None and not state.pending and checkpoint.get("fence"):
            prior = self.b.Fence(**checkpoint["fence"])
            require((prior.account_id, prior.region, prior.incident_id, prior.attempt_id, prior.lease_epoch,
                     prior.source_instance_id, prior.source_root_volume_id, prior.data_volume_id,
                     prior.candidate_instance_id, prior.writer_generation) ==
                    (binding.account_id, binding.region, scope.incident_id, hold.attempt_id, scope.token.version,
                     work.source.instance_id, work.source.root_volume_id, work.source.data_volume_id,
                     work.candidate.instance_id, work.source_generation) and
                    prior.original_delete_on_termination is False and prior.source_reentry_excluded is True and
                    self.b.epoch(prior.retention_observed_at) < self.b.epoch(prior.termination_observed_at) <= self.clock(),
                    "STORED_FENCE_SCOPE_CHANGED")
            fence = prior
        if fence:
            # Later steps rebuild this exact fence from the termination time it carries, never from a new reading.
            return self.effect(context, start, work.source.instance_id, {},
                               None, {"fenceSha256": self.b.digest(asdict(fence)), "fencedAtEpoch": int(self.clock()),
                                      "fenceTerminalAt": self.b.epoch(fence.termination_observed_at)})
        if state.pending:
            return self.wait(scope, work.step, pending=True)
        retired = self.port.retirement(state, binding) if scope.strategy == "evaluateRetiredWriter" else None
        if retired is None:
            # The fence was lost after the reservation, e.g. the stopped source was started again. Nothing was
            # applied, so the promotion is given back instead of holding the writer in a step it cannot finish.
            self.authority.withdraw_promotion(state, scope.token)
            return self.response(scope, "BLOCKED", "SOURCE_TERMINATION_NOT_AUTHORIZED"
                                 if scope.strategy == "evaluateRetiredWriter" else "SOURCE_FENCE_UNVERIFIED")
        self.verify_point(scope, state, hold, plan, binding)
        self.port.candidate(state, checkpoint, binding, launch, connected=False)
        self.verify_sql_receipts(scope, hold, checkpoint, binding)
        return self.effect(context, start, work.source.instance_id, retired,
                           lambda: self.port.ec2.terminate_instances(InstanceIds=[work.source.instance_id]) and None, None)

    def verify_point(self, scope, state, hold, plan, binding):
        if plan["kind"] == "ORIGINAL_VOLUME":
            return
        request = self.replacement.start_request(scope, hold, plan, RECOVER_DATABASE)
        admission = self.replacement.admission(scope, state, hold, plan, request)
        if admission.snapshot:
            self.port.sources.cloud.confirm_snapshot(admission, self.clock())
        else:
            self.port.sources.cloud.confirm_backup(admission, self.clock())
        latest = self.port.sources.plan(state, False)
        require(latest and latest["recovery_at"] <= plan["recovery_at"], "CANDIDATE_RECOVERY_POINT_SUPERSEDED")

    def verify_candidate(self, context, plan, checkpoint, binding, launch):
        scope, state, hold, _, _ = context
        candidate = self.port.candidate(state, checkpoint, binding, launch, connected=False)
        self.verify_sql_receipts(scope, hold, checkpoint, binding)
        self.verify_point(scope, state, hold, plan, binding)
        return self.advance(context, {"address": candidate["address"], "verifiedPointAtEpoch": int(self.clock())})

    def verify_sql_receipts(self, scope, hold, checkpoint, binding):
        tls = self.replacement.confirmed(scope, hold, PROVISION_TLS)
        database = self.replacement.confirmed(scope, hold, RECOVER_DATABASE)
        require(tls["certificateSha256"] == checkpoint["certificateSha256"] and
                tls["caDerSha256"] == binding.ca_der_sha256 and
                self.b.epoch(tls["issuedNotAfter"]) > self.clock() and
                database["evidenceSha256"] == checkpoint["databaseEvidence"], "CANDIDATE_SQL_EVIDENCE_CHANGED")

    def publish(self, context, checkpoint, binding, launch, start):
        scope, state, _, work, facts = context
        candidate = self.port.candidate(state, checkpoint, binding, launch, connected=True)
        require(candidate["address"] == facts["address"], "PROMOTION_CANDIDATE_ADDRESS_CHANGED")
        record = self.port.record(binding)
        target = record | {"ResourceRecords": [{"Value": candidate["address"]}]}
        require(state.retention is not None, "PROMOTION_SOURCE_ADDRESS_UNVERIFIED")
        before = record | {"ResourceRecords": [{"Value": address(state.retention.private_ipv4)}]}
        existing = record == target
        require(existing or record == before, "ACTIVE_SQL_RECORD_CHANGED")
        active_change = state.pending_dispatch_id
        propagated = existing
        if existing and active_change:
            change = self.port.dns.get_change(Id=active_change)["ChangeInfo"]
            propagated = change["Id"].removeprefix("/change/") == active_change and change["Status"] == "INSYNC"
        observed = {"dnsAtEpoch": int(self.clock()), "dnsTtl": target["TTL"], "dnsChangeId": active_change} if propagated else None
        require(not existing or state.pending or (state.last_effect and state.last_effect.intent.action == work.step),
                "DNS_PREEXISTING_CANDIDATE_RECORD")
        return self.effect(context, start, self.port.settings["zone_id"], {"before": before, "after": target},
                           lambda: self.port.change_dns(before, target), observed)

    def verify_ecs(self, context, checkpoint, binding, launch):
        scope, state, _, work, facts = context
        self.port.candidate(state, checkpoint, binding, launch, connected=True)
        require(self.port.record(binding)["ResourceRecords"] == [{"Value": facts["address"]}], "PROMOTION_DNS_DIVERGED")
        if self.clock() < facts["dnsAtEpoch"] + facts["dnsTtl"]:
            return self.wait(scope, work.step, pending=True)
        tasks = self.port.tasks()
        result = self.port.verify_application(state, scope, tasks, facts["address"])
        if result is None or self.port.tasks() != tasks:
            return self.wait(scope, work.step, pending=True)
        evidence = "ecs" if work.step == "verify-ecs" else "ecsFinal"
        return self.advance(context, {evidence: result, evidence + "AtEpoch": int(self.clock())})

    def snapshot_selection(self, context, binding, start):
        _, state, _, work, _ = context
        snapshots, cloud = self.port.sources.snapshots, self.port.sources.cloud
        if work.step == "retire-old-dlm":
            old = work.source.data_volume_id
            if old == state.writer.data_volume_id:
                return self.advance(context, {"oldDlmRetired": True})
            selector = {"Key": snapshots.TARGET_TAG, "Value": snapshots.TARGET_VALUE}
            disk = cloud.disk(old)
            if not disk:
                return self.effect(context, start, old, selector, None, {"oldDlmRetired": True})
            require(disk.get("VolumeId") == old and disk["State"] == "available" and disk["Attachments"] == [] and
                    all(tags(disk).get(key) == value for key, value in snapshots.SOURCE_TAGS.items()), "OLD_DATA_VOLUME_UNVERIFIED")
            value = tags(disk).get(selector["Key"])
            require(value is None or value == selector["Value"], "OLD_DLM_SELECTOR_CHANGED")
            return self.effect(context, start, old, selector,
                               lambda: cloud.ec2.delete_tags(Resources=[old], Tags=[selector]) and None,
                               {"oldDlmRetired": True} if value is None else None)
        volume = state.writer.data_volume_id
        active_tags = snapshots.active_volume_tags(state.generation)
        disk = cloud.disk(volume)
        require(disk and disk["VolumeId"] == volume and disk["KmsKeyId"] == binding.data_key_arn and
                all(tags(disk).get(key) == value for key, value in snapshots.SOURCE_TAGS.items()) and
                {attachment["InstanceId"] for attachment in disk["Attachments"]} == {state.writer.instance_id},
                "ACTIVE_DLM_VOLUME_UNVERIFIED")
        selected = all(tags(disk).get(key) == value for key, value in active_tags.items())
        return self.effect(context, start, volume, active_tags, lambda: cloud.ec2.create_tags(Resources=[volume],
                           Tags=[{"Key": key, "Value": value} for key, value in active_tags.items()]) and None,
                           {"activeDlmSelected": True} if selected else None,
                           before_advance=lambda current: {"retention": self.port.sources.retention(current)})
