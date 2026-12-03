"""Commission the first SQL writer of an empty DEV lab through the Storage & TLS adapter.

The `sql-lifecycle` reservation is the only authority while no writer exists. Every
remote effect is first recorded in it as a single pending intent, conditioned on its
revision, and is settled only from the adapter's receipt or an exact readback. The
writer is registered as generation 1 in the same transaction that advances the
reservation, and stays `commissioning`, invisible to the detector and to repairs, until
its runtime login, network, private DNS record, snapshot selector and first verified
backup are confirmed.
"""

from dataclasses import asdict, replace
import json

from .authority import AuthorityConflict, CommitUncertain, RegistryUnavailable, WriterIdentity, WriterState
from .promotion_aws import HOSTNAME, address, tags
from .replacement_sources import SourceRejected, require, utc

INITIALIZE = ("prepare_sql_instance", "prepare_recovery_volume", "provision_sql_tls", "recover_database",
              "apply_sql_schema")
MAINTENANCE = ("activate_sql_runtime", "start_sql_backups")
STEPS = INITIALIZE + ("register-writer", "select-backup-volume", "activate_sql_runtime", "connect-sql-runtime",
                      "publish-sql-writer", "start_sql_backups", "complete")
SUCCESS = {"prepare_sql_instance": "SQL_INSTANCE_PREPARED", "prepare_recovery_volume": "VOLUME_MOUNTED",
           "provision_sql_tls": "TLS_INSTALLED", "recover_database": "SQL_DATABASE_VERIFIED",
           "apply_sql_schema": "SQL_SCHEMA_APPLIED", "activate_sql_runtime": "SQL_RUNTIME_ACTIVATED",
           "start_sql_backups": "FIRST_BACKUP_VERIFIED"}
EFFECTS = {"prepare_sql_instance": {"launch-sql-candidate"},
           "prepare_recovery_volume": {"create-empty-volume", "attach-empty-volume", "mount-empty-volume"},
           "provision_sql_tls": {"prepare-sql-csr", "issue-sql-certificate", "install-sql-certificate"},
           "recover_database": {"recover-empty-database"}, "apply_sql_schema": {"apply-sql-schema"},
           "activate_sql_runtime": {"activate-sql-runtime"}, "start_sql_backups": {"start-sql-backups"}}
# The issuer accepts a TLS deadline at most 30 minutes ahead; each window stays below it.
WINDOW_SECONDS = 1500
# Control-plane effects here (tags, network groups, a record) land synchronously or are refused. Well past the window,
# longer than the 40 s gateway can still be sending one, a readback that still shows the effect absent proves it never
# applied: the attempt fails cleanly and can be retired instead of waiting on readback forever.
SETTLE_SECONDS = 120
DNS_TTL = 60
NEXT_START = {"OPERATION_NOT_RECORDED", "EFFECT_REQUIRES_START"}


class WindowExpired(Exception):
    """The mutation window closed with nothing pending: the attempt can only be retired."""


class InitialWriter:
    def __init__(self, store, receipts, sources, settings, clock, *, tls_transport=None, persist_tls_authorization=None,
                 dns=None, zone=None):
        self.store, self.receipts, self.sources, self.settings, self.clock = store, receipts, sources, settings, clock
        self.b, self.cloud = sources.adapter, sources.cloud
        self.tls_transport, self.persist_tls_authorization = tls_transport, persist_tls_authorization
        self.dns, self.zone = dns, zone

    # Reservation -------------------------------------------------------------------------------------------------

    def reserve(self, prior, query, binding, attempt, execution):
        location = self.sources.eligible_locations()
        require(location, "NO_ELIGIBLE_SQL_LOCATION")
        deployment = asdict(location[0])
        row = {"query": query, "binding": binding, "status": "initializing", "provisioningId": attempt,
               "generation": 1, "executionId": execution, "deployment": deployment, "step": INITIALIZE[0],
               "deadline": int(self.clock()) + WINDOW_SECONDS, "sequence": 0, "pending": None, "lastEffect": None,
               "evidence": {}, "reservedAtEpoch": int(self.clock())}
        return self.save(prior, row, None)

    def save(self, prior, row, writer, updated=None):
        after = {**row, "revision": prior["revision"] + 1 if prior else 1}
        try:
            written = self.store.change_lifecycle(prior, after, writer, updated)
        except RegistryUnavailable:
            raise CommitUncertain("SQL lifecycle write unconfirmed; reconcile by readback") from None
        if not written:
            raise AuthorityConflict("SQL lifecycle ownership changed")
        return after

    def current(self, row):
        latest = self.store.load_lifecycle()
        require(latest is not None and latest["query"] == row["query"] and latest["provisioningId"] == row["provisioningId"],
                "LIFECYCLE_RESERVATION_CHANGED")
        return latest

    # Shared request material -------------------------------------------------------------------------------------

    def deployment(self, row):
        return self.b.Deployment(**row["deployment"])

    def incident(self, row):
        return "commission-" + row["query"]["requestId"]

    def initialization(self, row):
        return self.b.Initialization("commission/dev/" + row["query"]["requestId"],
                                     "sql-lifecycle#" + self.b.digest([row["binding"], row["query"], row["provisioningId"]]))

    def envelope(self, row, operation):
        return {"schemaVersion": 1, "command": "POLL", "operation": operation,
                "operationId": self.b.digest([row["provisioningId"], operation]), "incidentId": self.incident(row),
                "environment": "dev", "attemptId": row["provisioningId"], "leaseEpoch": 1}

    def key(self, row, operation):
        return self.b.request_key(self.envelope(row, operation))

    def read(self, row, operation):
        query = self.envelope(row, operation)
        receipt = self.receipts.read(self.b.request_key(query))
        if receipt is not None:
            request = receipt["request"]
            require(all(request.get(name) == value for name, value in query.items() if name != "command") and
                    receipt["requestSha256"] == self.b.digest(request), "TECHNICAL_RECEIPT_SCOPE_CHANGED")
        return receipt

    def confirmed(self, row, operation):
        receipt = self.read(row, operation)
        require(receipt and receipt.get("status") == "SUCCEEDED" and receipt.get("code") == SUCCESS[operation],
                "TECHNICAL_PREREQUISITE_UNVERIFIED")
        return receipt["result"]

    def candidate(self, row):
        launch = self.confirmed(row, "prepare_sql_instance")
        volume = self.confirmed(row, "prepare_recovery_volume")["volumeId"]
        return launch, WriterIdentity(launch["instanceId"], launch["availabilityZone"], launch["provisioningId"],
                                      launch["rootVolumeId"], volume)

    def start_request(self, row, operation, writer=None):
        request = self.envelope(row, operation)
        empty = {"kind": self.b.EMPTY_DATABASE, "sourceRef": self.initialization(row).source_ref}
        zone = row["deployment"]["availability_zone_id"]
        if operation in MAINTENANCE:
            mode, generations = "MAINTENANCE", (1, 1)
            inputs = {"instanceId": writer.instance_id, "volumeId": writer.data_volume_id}
        else:
            mode, generations = "INITIALIZE", (0, 1)
            inputs = {"targetAzId": zone}
            if operation != "prepare_sql_instance":
                launch = self.confirmed(row, "prepare_sql_instance")
                inputs = {"instanceId": launch["instanceId"]}
                if operation == "prepare_recovery_volume":
                    inputs.update(targetAzId=zone, selectedSource=empty)
                else:
                    inputs["volumeId"] = self.confirmed(row, "prepare_recovery_volume")["volumeId"]
                    if operation == "recover_database":
                        inputs["selectedSource"] = empty
        authorization = self.b.digest([request, inputs, mode, row["executionId"], row["provisioningId"], row["binding"],
                                       row["deadline"]])
        return dict(request, command="START", mode=mode, activeGeneration=generations[0],
                    candidateGeneration=generations[1], bindingRef=row["binding"], authorizationRef=authorization,
                    deadlineAt=utc(row["deadline"]), input=inputs)

    def admission(self, row, operation, writer_state=None):
        binding = self.deployment(row)
        settings = self.settings
        if operation in MAINTENANCE:
            origin = self.sources.origin(writer_state, binding)
            activation = producer = None
            if operation == "activate_sql_runtime":
                secret = settings.get("runtime_secret")
                require(isinstance(secret, dict) and set(secret) == {"secretArn", "versionId"},
                        "RUNTIME_SECRET_BINDING_UNAVAILABLE")
                activation = self.b.RuntimeActivation(row["evidence"]["registration"], secret)
            else:
                producer = self.b.BackupProducer(self.key(row, "activate_sql_runtime"), utc(writer_state.activated_at))
            return self.b.Admission(row["executionId"], row["deadline"], binding, origin,
                                    public_backup_config=settings["public_backup_config"],
                                    probe_secret=settings.get("probe_secret"), producer=producer, activation=activation)
        tls = tls_plan = None
        if operation == "provision_sql_tls":
            tls_plan = self.b.TlsPlan(**settings["tls_plan"])
        if operation in {"recover_database", "apply_sql_schema"}:
            issued = self.confirmed(row, "provision_sql_tls")
            require(self.b.epoch(issued["issuedNotAfter"]) > self.clock(), "CANDIDATE_CERTIFICATE_EXPIRED")
            tls = self.b.TlsHandoff(self.key(row, "provision_sql_tls"), issued["instanceId"], issued["volumeId"],
                                    issued["caDerSha256"])
        return self.b.Admission(row["executionId"], row["deadline"], binding, None, None, tls,
                                settings["public_backup_config"], tls_plan=tls_plan,
                                probe_secret=settings.get("probe_secret"), initialization=self.initialization(row))

    # One permitted effect at a time ------------------------------------------------------------------------------

    def begin(self, row, operation_key, action, authorization_ref, effect, target):
        """Record one write-ahead intent; a confirmed write is the single dispatch permit."""
        require(row["pending"] is None, "Pending effect requires reconciliation")
        last = row["lastEffect"]
        require(not last or last["effectSha256"] != effect, "EFFECT_ALREADY_RECONCILED")
        pending = {"sequence": row["sequence"] + 1, "action": action, "operationKey": operation_key,
                   "authorizationRef": authorization_ref, "effectSha256": effect, "target": target}
        try:
            self.save(row, {**row, "sequence": row["sequence"] + 1, "pending": pending}, self.store.load())
        except AuthorityConflict as error:
            if isinstance(error, CommitUncertain) or self.store.load_lifecycle().get("pending") == pending:
                raise CommitUncertain("Dispatch permission was not acknowledged") from None
            raise
        # A reservation that expires after recording its intent is not a denial.
        if self.clock() >= row["deadline"]:
            raise CommitUncertain("Lifecycle window ended after recording intent")
        return pending

    def settle(self, row, evidence, *, applied=True):
        pending = row["pending"]
        last = {"sequence": pending["sequence"], "action": pending["action"], "effectSha256": pending["effectSha256"],
                "evidenceSha256": evidence, "result": "applied" if applied else "not-applied"}
        return self.save(row, {**row, "pending": None, "lastEffect": last}, self.store.load())

    def settle_receipt(self, row):
        """Clear the pending adapter intent once its exact receipt observation exists."""
        pending = row["pending"]
        operation = row["step"]
        if not pending or operation not in SUCCESS or pending["operationKey"] != self.key(row, operation):
            return row
        receipt = self.read(row, operation)
        if not receipt or receipt["request"]["authorizationRef"] != pending["authorizationRef"]:
            return row
        observation = receipt["observations"].get(pending["action"])
        dispatch = receipt["dispatches"].get(pending["action"])
        if not observation or not dispatch:
            return row
        evidence = {name: value for name, value in observation.items() if name != "evidenceSha256"}
        require(self.b.digest(evidence) == observation["evidenceSha256"] and evidence["action"] == pending["action"] and
                evidence["effectSha256"] == dispatch["effectSha256"] == pending["effectSha256"],
                "TECHNICAL_EFFECT_EVIDENCE_CHANGED")
        # The adapter settles FAILED only for outcomes proven to have changed nothing.
        return self.settle(row, observation["evidenceSha256"], applied=receipt.get("status") != "FAILED")

    # Adapter operations ------------------------------------------------------------------------------------------

    def technical(self, row, writer_state, command, enabled):
        operation = row["step"]
        writer = writer_state.writer if writer_state else None
        start = command == "START" and enabled and self.clock() < row["deadline"] and row["pending"] is None
        query = self.start_request(row, operation, writer) if start else self.envelope(row, operation)
        firmware = self.b.RecoveryAdapter(self.cloud, self.receipts, lambda request: admit(request),
                                          lambda *args: grant(*args), tls=self.tls_transport, clock=self.clock)

        def admit(request):
            try:
                latest = self.current(row)
                require(latest["step"] == operation and latest["pending"] is None and
                        request == self.start_request(latest, operation, writer), "OPERATION_AUTHORIZATION_CHANGED")
                return self.admission(latest, operation, writer_state)
            except SourceRejected as error:
                raise self.b.Rejected(str(error)) from None

        def grant(request, admission, action, target, effect):
            try:
                latest = self.current(row)
                require(latest["step"] == operation and request == self.start_request(latest, operation, writer) and
                        self.clock() < latest["deadline"], "OPERATION_AUTHORIZATION_STALE")
                self.validate(latest, firmware, request, admission, action, target, effect)
                self.begin(latest, self.b.request_key(request), action, request["authorizationRef"], effect, target)
                return True
            except CommitUncertain:
                raise
            except (AuthorityConflict, SourceRejected):
                return False

        reply = firmware.invoke(query)
        row = self.settle_receipt(self.current(row))
        receipt = self.read(row, operation)
        status, code = reply["status"], reply["code"]
        if receipt and receipt.get("status") == "SUCCEEDED" and receipt.get("code") == SUCCESS[operation] and not row["pending"]:
            return self.advance(row, writer_state, {operation: self.key(row, operation)})
        if row["pending"]:
            return self.wait(row, operation, pending=True)
        if status in {"FAILED", "BLOCKED"} and code not in NEXT_START:
            return self.fail(row, code)
        if self.clock() >= row["deadline"]:
            return self.fail(row, "INITIALIZATION_WINDOW_EXPIRED")
        known_next = (reply.get("result") or {}).get("nextEffect")
        next_start = enabled and (known_next or code in NEXT_START)
        return self.respond(row, "IN_PROGRESS", code, operation=operation, nextCommand="START" if next_start else "POLL")

    def validate(self, row, firmware, request, admission, action, target, effect):
        """The permit covers only this operation's reviewed effect on this attempt's resources."""
        operation = request["operation"]
        receipt = self.read(row, operation)
        require(receipt and receipt["admission"] == asdict(admission) and receipt["request"] == request,
                "TECHNICAL_AUTHORIZATION_CHANGED")
        dispatch = receipt["dispatches"].get(action)
        require(action in EFFECTS[operation] and dispatch and dispatch["effectSha256"] == effect and
                effect == self.b.digest({"requestSha256": receipt["requestSha256"], "action": action,
                                         "params": dispatch["params"]}), "EFFECT_PARAMETERS_UNAUTHENTICATED")
        binding, params = admission.deployment, dispatch["params"]
        require(target.get("provisioningId") == row["provisioningId"] and
                target.get("availabilityZoneId") == binding.availability_zone_id, "EFFECT_OUTSIDE_AUTHORIZED_TARGET")
        if action == "launch-sql-candidate":
            token = self.b.launch_token(request, admission)
            require(target == self.b.launch_target(admission, token, row["provisioningId"]) and
                    params == self.cloud.launch_input(binding, token, row["provisioningId"]),
                    "LAUNCH_OUTSIDE_AUTHORIZED_TARGET")
            return
        launch = self.confirmed(row, "prepare_sql_instance")
        require(target.get("instanceId") == launch["instanceId"], "EFFECT_OUTSIDE_AUTHORIZED_TARGET")
        if action == "create-empty-volume":
            require(target.get("initializationRef") == admission.initialization.source_ref and
                    params == firmware.volume_parameters(request, admission, launch), "VOLUME_OUTSIDE_AUTHORIZED_TARGET")
            return
        volume_row = receipt if operation == "prepare_recovery_volume" else self.read(row, "prepare_recovery_volume")
        volume = volume_row["observations"]["create-empty-volume"]["result"]["volumeId"]
        require(target.get("dataVolumeId") == volume and request["input"].get("volumeId", volume) == volume,
                "EFFECT_OUTSIDE_AUTHORIZED_TARGET")
        if action == "attach-empty-volume":
            require(params == {"InstanceId": launch["instanceId"], "VolumeId": volume, "Device": self.b.DATA_DEVICE},
                    "ATTACHMENT_OUTSIDE_AUTHORIZED_TARGET")
            return
        if action in {"prepare-sql-csr", "issue-sql-certificate", "install-sql-certificate"}:
            return self.validate_tls(row, request, admission, receipt, launch, action, dispatch)
        if action in {"mount-empty-volume", "recover-empty-database"}:
            command = "prepare-storage" if action == "mount-empty-volume" else "recover-database"
            expected = self.cloud.command_input(admission, request, launch["instanceId"], volume, command,
                                                row["deadline"], dispatch["requestedAt"], receipt["requestSha256"],
                                                firmware.host_source(receipt, admission, launch, volume))
        elif action == "start-sql-backups":
            from backup_steps import command_input as backup_input

            expected = backup_input(admission, request, dispatch["requestedAt"], receipt["requestSha256"])
        else:
            from runtime_steps import command_input as runtime_input

            expected = runtime_input(admission, request, target, operation, dispatch["requestedAt"], receipt["requestSha256"])
        match_timeout(expected, params)
        require(params == expected, "EFFECT_PARAMETERS_CHANGED")

    def validate_tls(self, row, request, admission, receipt, launch, action, dispatch):
        from tls_steps import command_input, scope_for

        binding = scope_for(request, admission, launch["provisioningId"])
        plan = admission.tls_plan
        observations = receipt["observations"]
        if action == "issue-sql-certificate":
            csr = observations["prepare-sql-csr"]["result"]
            require(dispatch["params"] == {"authorizationRef": request["authorizationRef"], "commandId": csr["commandId"]},
                    "TLS_EFFECT_PARAMETERS_CHANGED")
            # The issuer signs a first writer only for this exact initial reservation and pending intent.
            self.persist_tls_authorization({
                "schemaVersion": 1, "authorizationRef": request["authorizationRef"], "executionId": row["executionId"],
                "leaseEpoch": 1, "activeGeneration": 0, "operation": "provision_sql_tls",
                "requestSha256": receipt["requestSha256"], "documentName": plan.document_name,
                "documentVersion": plan.document_version, "scope": binding, "initialReservation": True})
            return
        artifact = None
        if action == "install-sql-certificate":
            issue = observations["issue-sql-certificate"]["result"]
            record = self.tls_transport.receipt(issue["issueRef"])
            require(record and record["bindingSha256"] == self.b.digest(binding), "TLS_ISSUANCE_SCOPE_CHANGED")
            artifact = {key: record[key] for key in ("bindingSha256", "csrSha256", "certificateDer", "rootDer")}
        expected = command_input(plan, binding, receipt["requestSha256"], "install-tls" if artifact else "prepare-csr",
                                 dispatch["requestedAt"], artifact)
        match_timeout(expected, dispatch["params"])
        require(dispatch["params"] == expected, "TLS_EFFECT_PARAMETERS_CHANGED")

    # Coordinator effects -----------------------------------------------------------------------------------------

    def effect(self, row, step, start, resource, parameters, dispatch, observed, *, absent=False):
        """Write-ahead intent for a control-plane change; only readback settles it.

        `absent` says the readback positively shows the resource without the change (not merely unconfirmed).
        """
        key = "sql-operation#" + self.b.digest([row["provisioningId"], step])
        effect = self.b.digest([key, resource, parameters])
        pending = row["pending"]
        if pending:
            require(pending["operationKey"] == key and pending["action"] == step and pending["effectSha256"] == effect,
                    "LIFECYCLE_PENDING_EFFECT_CHANGED")
            if observed is None:
                if absent and self.clock() >= row["deadline"] + SETTLE_SECONDS:
                    self.settle(row, self.b.digest([effect, "absent"]), applied=False)
                    raise WindowExpired()
                return None
            row = self.settle(row, self.b.digest([effect, observed]))
        if observed is not None:
            return observed
        if not start:
            if self.clock() >= row["deadline"]:
                raise WindowExpired()
            return None
        self.begin(row, key, step, key, effect, {"resourceId": resource, "provisioningId": row["provisioningId"]})
        try:
            dispatch()
        except Exception:
            # Once permitted, only readback can settle this effect.
            pass
        return None

    def host(self, row, writer):
        binding = self.deployment(row)
        self.cloud.scope(binding)
        host = self.sources.source_host(binding, writer)
        require(host and host["State"]["Name"] == "running" and host.get("SubnetId") == binding.subnet_id and
                host.get("ImageId") == binding.image_id and not host.get("PublicIpAddress") and
                host.get("MetadataOptions", {}).get("HttpTokens") == "required", "FIRST_WRITER_IDENTITY_CHANGED")
        interfaces = host.get("NetworkInterfaces", [])
        require(len(interfaces) == 1 and interfaces[0].get("Attachment", {}).get("DeviceIndex") == 0 and
                not interfaces[0].get("Association") and interfaces[0]["SubnetId"] == binding.subnet_id,
                "FIRST_WRITER_INTERFACE_CHANGED")
        groups = sorted(group["GroupId"] for group in interfaces[0].get("Groups", []))
        management, service = [binding.management_group_id], sorted([binding.management_group_id,
                                                                     binding.service_group_id])
        require(groups in (management, service), "FIRST_WRITER_NETWORK_CHANGED")
        return host, interfaces[0], groups, service

    # Steps -------------------------------------------------------------------------------------------------------

    def run(self, row, command, *, enabled):
        writer_state = self.store.load()
        step = row["step"]
        if row["status"] == "commissioned":
            return self.respond(row, "INITIALIZED", "FIRST_WRITER_COMMISSIONED", writer=asdict(writer_state.writer),
                                generation=writer_state.generation)
        if row["status"] == "initialFailed":
            return self.respond(row, "BLOCKED", row["failure"], requiresRetirement=True,
                                candidate=row.get("candidate"))
        if step in INITIALIZE or step == "register-writer":
            require(writer_state is None, "WRITER_ALREADY_REGISTERED")
        else:
            require(writer_state is not None and writer_state.lifecycle == "commissioning" and
                    writer_state.generation == 1, "FIRST_WRITER_REGISTRATION_CHANGED")
        if row["status"] == "initializing" and step not in INITIALIZE and step != "register-writer":
            require(False, "LIFECYCLE_STEP_CHANGED")
        start = command == "START" and enabled and self.clock() < row["deadline"]
        try:
            return self.step(row, writer_state, step, command, enabled, start)
        except WindowExpired:
            return self.fail(self.current(row), "INITIALIZATION_WINDOW_EXPIRED")

    def step(self, row, writer_state, step, command, enabled, start):
        if step in SUCCESS:
            return self.technical(row, writer_state, command, enabled)
        if step == "register-writer":
            return self.register(row)
        writer = writer_state.writer
        if step == "select-backup-volume":
            return self.select_volume(row, writer_state, start)
        if step == "connect-sql-runtime":
            _, interface, groups, service = self.host(row, writer)
            observed = {"networkAtEpoch": int(self.clock())} if groups == service else None
            done = self.effect(row, step, start, interface["NetworkInterfaceId"], {"groups": service}, lambda:
                               self.cloud.ec2.modify_network_interface_attribute(
                                   NetworkInterfaceId=interface["NetworkInterfaceId"], Groups=service), observed,
                               absent=observed is None)
            return self.next_or_wait(row, writer_state, step, done)
        if step == "publish-sql-writer":
            return self.publish(row, writer_state, start)
        require(step == "complete", "LIFECYCLE_STEP_CHANGED")
        return self.complete(row, writer_state)

    def register(self, row):
        launch, candidate = self.candidate(row)
        for operation in INITIALIZE:
            self.confirmed(row, operation)
        binding = self.deployment(row)
        self.cloud.scope(binding)
        current = self.cloud.candidate(binding, None, launch["launchClientToken"], launch["provisioningId"],
                                       launch["instanceId"])
        disk = self.cloud.disk(candidate.data_volume_id)
        require(current and current["rootVolumeId"] == candidate.root_volume_id and disk and
                self.cloud.attachment(disk, current) == "attached", "CANDIDATE_READBACK_CHANGED")
        now = int(self.clock())
        writer = WriterState(revision=1, writer=candidate, generation=1, activated_at=now, lifecycle="commissioning")
        registration = "sql-lifecycle#" + self.b.digest([row["provisioningId"], asdict(candidate),
                                                         self.key(row, "apply_sql_schema")])
        # Maintenance and control-plane effects get a fresh window bounded like every other mutation window.
        following = {**row, "status": "commissioning", "step": "select-backup-volume", "deadline": now + WINDOW_SECONDS,
                     "candidate": asdict(candidate), "evidence": {**row["evidence"], "registration": registration}}
        try:
            row = self.save(row, following, None, writer)
        except CommitUncertain:
            observed = self.store.load_lifecycle()
            if observed is None or {**observed, "revision": 0} != {**following, "revision": 0}:
                raise
            row = observed
        return self.respond(row, "IN_PROGRESS", "FIRST_WRITER_REGISTERED", writer=asdict(candidate), nextCommand="START")

    def select_volume(self, row, writer_state, start):
        snapshots, writer = self.sources.snapshots, writer_state.writer
        binding = self.deployment(row)
        active = snapshots.active_volume_tags(writer_state.generation)
        disk = self.cloud.disk(writer.data_volume_id)
        require(disk and disk["VolumeId"] == writer.data_volume_id and disk["KmsKeyId"] == binding.data_key_arn and
                all(tags(disk).get(key) == value for key, value in snapshots.SOURCE_TAGS.items()) and
                {item["InstanceId"] for item in disk["Attachments"]} == {writer.instance_id}, "ACTIVE_DLM_VOLUME_UNVERIFIED")
        selected = all(tags(disk).get(key) == value for key, value in active.items())
        done = self.effect(row, "select-backup-volume", start, writer.data_volume_id, active,
                           lambda: self.cloud.ec2.create_tags(Resources=[writer.data_volume_id], Tags=[
                               {"Key": key, "Value": value} for key, value in active.items()]),
                           {"activeDlmSelected": True} if selected else None, absent=not selected)
        if done is None:
            return self.wait(self.current(row), "select-backup-volume", pending=True)
        # The generation tag now identifies this volume; its witness authenticates the writer's origin.
        retention = self.sources.retention(writer_state)
        updated = replace(writer_state, revision=writer_state.revision + 1, retention=retention)
        latest = self.current(row)
        row = self.save(latest, {**latest, "step": "activate_sql_runtime"}, writer_state, updated)
        return self.respond(row, "IN_PROGRESS", "FIRST_WRITER_STEP_VERIFIED", step=row["step"], nextCommand="START")

    def publish(self, row, writer_state, start):
        host, _, groups, service = self.host(row, writer_state.writer)
        require(groups == service, "FIRST_WRITER_NOT_CONNECTED")
        binding = self.deployment(row)
        private = address(host["PrivateIpAddress"])
        target = {"Name": HOSTNAME, "Type": "A", "TTL": DNS_TTL, "ResourceRecords": [{"Value": private}]}
        record = self.record(binding)
        require(record is None or record == target, "ACTIVE_SQL_RECORD_CHANGED")
        observed = None
        if record == target:
            change = (row["pending"] or {}).get("changeId") or row["evidence"].get("dnsChangeId")
            if change is None or self.dns.get_change(Id=change)["ChangeInfo"]["Status"] == "INSYNC":
                observed = {"dnsAtEpoch": int(self.clock()), "dnsTtl": DNS_TTL, "address": private}

        def create():
            # CREATE fails if any record exists, so a lost acknowledgement never overwrites another address.
            info = self.dns.change_resource_record_sets(HostedZoneId=self.zone, ChangeBatch={
                "Changes": [{"Action": "CREATE", "ResourceRecordSet": target}]})["ChangeInfo"]
            latest = self.current(row)
            self.save(latest, {**latest, "evidence": {**latest["evidence"],
                                                      "dnsChangeId": info["Id"].removeprefix("/change/")}},
                      self.store.load())

        done = self.effect(row, "publish-sql-writer", start, self.zone, {"create": target}, create, observed,
                           absent=record is None)
        return self.next_or_wait(row, writer_state, "publish-sql-writer", done)

    def record(self, binding):
        from .promotion_aws import AwsPromotion

        return AwsPromotion(self.sources, self.dns, None, {"zone_id": self.zone}, None).record(binding, allow_absent=True)

    def complete(self, row, writer_state):
        launch, candidate = self.candidate(row)
        require(writer_state.writer == candidate and writer_state.retention is not None, "FIRST_WRITER_REGISTRATION_CHANGED")
        for operation in MAINTENANCE:
            self.confirmed(row, operation)
        host, _, groups, service = self.host(row, candidate)
        require(groups == service and self.record(self.deployment(row)) == {
            "Name": HOSTNAME, "Type": "A", "TTL": DNS_TTL, "ResourceRecords": [{"Value": address(host["PrivateIpAddress"])}]},
            "FIRST_WRITER_ROUTE_DIVERGED")
        updated = replace(writer_state, revision=writer_state.revision + 1, lifecycle=None)
        row = self.save(row, {**row, "status": "commissioned", "completedAtEpoch": int(self.clock())}, writer_state, updated)
        return self.respond(row, "INITIALIZED", "FIRST_WRITER_COMMISSIONED", writer=asdict(candidate), generation=1)

    # Flow helpers ------------------------------------------------------------------------------------------------

    def advance(self, row, writer_state, evidence):
        step = STEPS[STEPS.index(row["step"]) + 1]
        row = self.save(row, {**row, "step": step, "evidence": {**row["evidence"], **evidence}}, writer_state)
        return self.respond(row, "IN_PROGRESS", "FIRST_WRITER_STEP_VERIFIED", step=step, nextCommand="START")

    def next_or_wait(self, row, writer_state, step, observed):
        if observed is None:
            return self.wait(self.current(row), step, pending=True)
        latest = self.current(row)
        return self.advance(latest, writer_state, {step: observed})

    def fail(self, row, code):
        # A launched or partially prepared candidate is never replaced by another attempt without retirement.
        failed = {**row, "status": "initialFailed", "failure": code, "candidate": self.partial_candidate(row)}
        row = self.save(row, failed, self.store.load())
        return self.respond(row, "BLOCKED", code, requiresRetirement=True, candidate=row["candidate"])

    def partial_candidate(self, row):
        """What retirement must remove: the launched host, its root and any data volume created for it."""
        try:
            launch = self.confirmed(row, "prepare_sql_instance")
        except (AuthorityConflict, SourceRejected):
            return None
        volume = self.read(row, "prepare_recovery_volume")
        created = ((volume or {}).get("observations") or {}).get("create-empty-volume")
        return {"instance_id": launch["instanceId"], "availability_zone": launch["availabilityZone"],
                "provisioning_id": launch["provisioningId"], "root_volume_id": launch["rootVolumeId"],
                "data_volume_id": created["result"]["volumeId"] if created else None}

    def wait(self, row, step, *, pending):
        if self.clock() >= row["deadline"]:
            return self.respond(row, "UNKNOWN", "INITIALIZATION_READBACK_DEADLINE", step=step, nextCommand="POLL")
        return self.respond(row, "UNKNOWN" if pending else "IN_PROGRESS", "FIRST_WRITER_READBACK_REQUIRED",
                            step=step, nextCommand="POLL" if pending else "START")

    def respond(self, row, status, code, **values):
        return {"schema": "sql-writer-lifecycle.v1", "status": status, "code": code,
                "requestId": row["query"]["requestId"], "provisioningId": row["provisioningId"], "step": row["step"],
                **values}


def match_timeout(expected, actual):
    # The adapter computes a command before recording its dispatch; allow the clock to advance one second.
    if "TimeoutSeconds" not in expected:
        return
    seconds = actual.get("TimeoutSeconds")
    require(type(seconds) is int and expected["TimeoutSeconds"] <= seconds <= min(45, expected["TimeoutSeconds"] + 1),
            "SSM_EFFECT_TIMEOUT_CHANGED")
    expected["TimeoutSeconds"] = seconds
