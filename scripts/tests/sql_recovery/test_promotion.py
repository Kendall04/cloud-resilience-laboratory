"""Offline promotion contract, including the irreversible boundary."""

from dataclasses import dataclass, replace
from types import SimpleNamespace
import json
import unittest

from test_authority_contract import MemoryStore, SOURCE, TARGET
from scripts.sql_recovery.authority import AuthorityConflict, Promotion, ReplacementHold, RetentionWitness, SqlWriterAuthority
from scripts.sql_recovery.lifecycle import retirement_identities
from scripts.sql_recovery.promotion import PromotionCoordinator
from scripts.sql_recovery.promotion_aws import AwsPromotion
from scripts.sql_recovery.replacement_sources import SourceRejected
from scripts.sql_recovery.service import RecoveryRequest, digest, instant


@dataclass(frozen=True)
class Fence:
    source_instance_id: str
    candidate_instance_id: str
    writer_generation: int
    termination_observed_at: str = "2026-11-30T06:55:43Z"


class Replacement:
    def __init__(self, clock, store):
        self.authority = SqlWriterAuthority(store, clock=clock)
        self.clock = clock
        self.b = SimpleNamespace(Deployment=SimpleNamespace, digest=digest, epoch=instant, canonical=json.dumps, Fence=Fence)
        self.binding_digest, self.fenced = "b" * 64, True
        self.current_execution = "execution-one"

    def reply(self, scope, status, code, **values):
        return {"status": status, "code": code, **values}

    def verify_incident(self, scope):
        return scope.execution_id == self.current_execution

    def confirmed(self, scope, hold, op):
        return {"instanceId": TARGET.instance_id, "evidenceSha256": "d" * 64, "certificateSha256": "c" * 64,
                "issuedNotAfter": "2030-01-01T00:00:00Z", "caDerSha256": "a" * 64}

    def fence(self, *args):
        return Fence(SOURCE.instance_id, TARGET.instance_id, 1) if self.fenced else None

    def start_request(self, *args):
        return {}

    def admission(self, *args):
        return SimpleNamespace(snapshot=False)


class Port:
    def __init__(self, replacement):
        self.replacement = replacement
        self.settings = {"zone_id": "ZTEST"}
        self.group = ["sg-management"]
        self.ip = "10.0.0.5"
        self.suspended = False
        self.retire_allowed = True
        self.fail_dns_ack = False
        self.actions = []
        self.activation = lambda flow, context, *_: flow.advance(context, {"runtimeLogin": "verified-mock"})
        self.backups = lambda flow, context, *_: flow.advance(context, {"backupReceipt": "verified-mock"})
        self.ec2 = SimpleNamespace(modify_network_interface_attribute=self.network, terminate_instances=self.terminate,
                                   delete_tags=self.delete_tags, create_tags=self.create_tags)
        self.dns = SimpleNamespace(get_change=lambda Id: {"ChangeInfo": {"Id": Id, "Status": "INSYNC"}})
        self.tags = {SOURCE.data_volume_id: {"Role": "sql-data", "SqlSnapshotTarget": "dev-active-sql-data"},
                     TARGET.data_volume_id: {"Role": "sql-data"}}
        self.latest = {"recovery_at": 1}
        self.sources = SimpleNamespace(cloud=SimpleNamespace(ec2=self.ec2, disk=self.disk, confirm_backup=lambda *_: True),
            snapshots=SimpleNamespace(SOURCE_TAGS={"Role": "sql-data"}, TARGET_TAG="SqlSnapshotTarget",
                TARGET_VALUE="dev-active-sql-data", active_volume_tags=lambda gen: {
                    "SqlWriterGeneration": str(gen), "SqlSnapshotTarget": "dev-active-sql-data"}),
            retention=lambda state: RetentionWitness("1", "us-east-1", "vpc", state.generation, state.writer, "use1-az1",
                "1970-01-01T00:00:01Z", "", "key", 44, "10.0.0.7"),
            plan=lambda *_: self.latest)

    def retirement(self, state, binding):
        return {"instanceId": state.writer.instance_id} if self.retire_allowed else None

    def terminate(self, **kwargs):
        self.actions.append(("terminate", kwargs))
        # Like boto3, a mutation returns a response document, never a dispatch identity.
        return {"TerminatingInstances": [{"InstanceId": kwargs["InstanceIds"][0]}], "ResponseMetadata": {}}

    def candidate(self, state, checkpoint, binding, launch, *, connected):
        expected = ["sg-management", "sg-service"]
        if connected is not None and self.group != (expected if connected else ["sg-management"]):
            raise SourceRejected("NETWORK_CHANGED")
        return {"interfaceId": "eni-linked", "groups": self.group, "expectedGroups": expected, "address": "10.0.0.7"}

    def network(self, **kwargs):
        self.actions.append(("network", kwargs))
        self.group = kwargs["Groups"]
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def record(self, binding):
        return {"Name": "sql.demo.internal.", "Type": "A", "TTL": 1, "ResourceRecords": [{"Value": self.ip}]}

    def change_dns(self, before, after):
        assert self.record(None) == before
        self.actions.append(("dns", after))
        self.ip = after["ResourceRecords"][0]["Value"]
        if self.fail_dns_ack:
            raise TimeoutError()
        return "dns-change"

    def tasks(self):
        return [{"arn": "task-one", "address": "10.0.0.8"}]

    def verify_application(self, state, scope, tasks, addr):
        return None if self.suspended else {"taskCount": 1, "syntheticRolledBack": True, "recoveredDataDecrypted": True}

    def disk(self, volume):
        active = volume == TARGET.data_volume_id
        return {"VolumeId": volume, "KmsKeyId": "key", "State": "in-use" if active else "available",
                "Attachments": [{"InstanceId": TARGET.instance_id}] if active else [],
                "Tags": [{"Key": k, "Value": v} for k, v in self.tags[volume].items()]}

    def delete_tags(self, Resources, Tags):
        self.actions.append(("retire-dlm", Resources))
        for tag in Tags:
            self.tags[Resources[0]].pop(tag["Key"])

    def create_tags(self, Resources, Tags):
        self.actions.append(("select-dlm", Resources))
        self.tags[Resources[0]].update({tag["Key"]: tag["Value"] for tag in Tags})


class PromotionTests(unittest.TestCase):
    def configure(self, *, strategy="evaluateReplacement", point="ORIGINAL_VOLUME"):
        self.now = 100
        self.store = MemoryStore()
        self.replacement = Replacement(lambda: self.now, self.store)
        authority = self.replacement.authority
        writer = authority.register_initial(SOURCE)
        witness = RetentionWitness("1", "us-east-1", "vpc", 1, SOURCE, "use1-az1",
            "1970-01-01T00:00:01Z", "", "key", 90, "10.0.0.5")
        writer = authority.record_retention(writer, witness)
        self.scope = RecoveryRequest("a" * 64, "execution-one", SOURCE, 1, 0, 90, 110, strategy)
        plan = {"deployment": {"ca_der_sha256": "a" * 64, "data_key_arn": "key"}, "kind": point, "recovery_at": 1}
        hold = ReplacementHold(self.scope.incident_id, TARGET.provisioning_id, self.replacement.binding_digest, json.dumps(plan))
        authority.reserve_replacement(writer, self.scope.token, hold, 120)
        from dataclasses import asdict
        checkpoint = {"attemptId": hold.attempt_id, "authorityVersion": 1, "writerGeneration": 1,
                      "candidate": asdict(TARGET), "candidateZoneId": "use1-az1", "databaseEvidence": "d" * 64,
                      "certificateSha256": "c" * 64}
        authority.replacement_checkpoint(self.scope.token, hold, json.dumps(checkpoint))
        self.now = 121
        self.port = Port(self.replacement)
        self.flow = PromotionCoordinator(self.replacement, self.port)

    def run_command(self, command="START"):
        return self.flow.run(self.scope, command, enabled=True)

    def step(self):
        return self.store.load().replacement.promotion.step

    def until(self, expected):
        command = "START"
        for _ in range(25):
            if self.store.load().replacement.promotion and self.step() == expected:
                return
            result = self.run_command(command)
            command = result["nextCommand"]
        self.fail(f"did not reach {expected}")

    def test_missing_runtime_adapter_blocks_before_fencing_or_expanding_the_lease(self):
        self.configure(strategy="evaluateRetiredWriter", point="S3_BACKUP")
        self.port.activation = None
        before = self.store.load()
        self.assertEqual("STORAGE_RUNTIME_ACTIVATION_UNAVAILABLE", self.run_command()["code"])
        self.assertEqual(before, self.store.load())
        self.assertEqual([], self.port.actions)

    def test_unfenceable_source_reserves_nothing_and_a_lost_fence_gives_the_promotion_back(self):
        for strategy, code in (("investigateAvailabilityZone", "SOURCE_FENCE_UNVERIFIED"),
                               ("evaluateRetiredWriter", "SOURCE_TERMINATION_NOT_AUTHORIZED")):
            self.configure(strategy=strategy, point="S3_BACKUP")
            self.replacement.fenced = False
            self.port.retire_allowed = False
            before = self.store.load()
            reply = self.run_command()
            self.assertEqual(("BLOCKED", code), (reply["status"], reply["code"]))
            self.assertEqual(before, self.store.load())
            self.assertEqual([], self.port.actions)
            # The candidate still awaits promotion, so an explicit retirement can remove it.
            self.assertEqual(2, len(retirement_identities(before, 10 ** 6)))
        # A retired source that is started again after the reservation loses its fence before any effect.
        self.configure(strategy="evaluateRetiredWriter", point="S3_BACKUP")
        self.replacement.fenced = False
        self.run_command()
        self.assertEqual("fence-source", self.step())
        self.port.retire_allowed = False
        reply = self.run_command()
        self.assertEqual(("BLOCKED", "SOURCE_TERMINATION_NOT_AUTHORIZED"), (reply["status"], reply["code"]))
        state = self.store.load()
        self.assertIsNone(state.replacement.promotion)
        self.assertIsNotNone(state.replacement.continuation)
        self.assertEqual([], self.port.actions)
        # Once the source is fenced the same candidate is promoted, and a started promotion is never given back.
        self.replacement.fenced = True
        self.until("verify-recovery-point")
        with self.assertRaisesRegex(AuthorityConflict, "withdrawal"):
            self.replacement.authority.withdraw_promotion(self.store.load(), self.scope.token)

    def test_retirement_requires_positive_termination_and_rejects_stale_recovery_point(self):
        self.configure(strategy="evaluateRetiredWriter", point="S3_BACKUP")
        self.replacement.fenced = False
        self.run_command()
        self.assertEqual("POLL", self.run_command()["nextCommand"])
        self.assertEqual("POLL", self.run_command()["nextCommand"])
        self.assertEqual(["terminate"], [action for action, _ in self.port.actions])
        self.replacement.fenced = True
        self.run_command("POLL")
        self.port.latest["recovery_at"] = 10
        with self.assertRaisesRegex(SourceRejected, "SUPERSEDED"):
            self.run_command()
        self.assertEqual(SOURCE, self.store.load().writer)
        self.assertEqual("verify-recovery-point", self.step())

    def test_dns_ack_loss_and_old_ecs_connections_keep_new_writer_reserved_until_verified(self):
        self.configure()
        self.port.fail_dns_ack = True
        self.until("publish-sql-writer")
        result = self.run_command()
        self.assertEqual("UNKNOWN", result["status"])
        self.assertEqual("10.0.0.7", self.port.ip)
        before = self.store.load()
        with self.assertRaises(AuthorityConflict):
            self.replacement.authority.acquire("another-writer", 1, 10, writer=SOURCE, generation=1)
        self.assertEqual("POLL", result["nextCommand"])
        # The DNS acknowledgement was lost. An exact record readback settles the existing effect.
        self.run_command("POLL")
        self.assertIsNone(self.store.load().pending)
        self.assertNotEqual(before, self.store.load())
        self.run_command()
        self.assertEqual(TARGET, self.store.load().writer)
        self.now += 2
        self.port.suspended = True
        self.assertEqual("verify-ecs", self.run_command()["step"])
        self.assertEqual(TARGET, self.store.load().writer)
        self.assertEqual(2, self.store.load().generation)
        self.port.suspended = False
        self.until("complete")
        receipt = self.run_command()["receipt"]
        self.assertEqual(receipt, self.run_command("POLL")["receipt"])
        self.assertEqual(["network", "dns", "retire-dlm", "select-dlm"], [action for action, _ in self.port.actions])
        self.assertIsNone(self.store.load().replacement)
        self.assertTrue(receipt["evidence"]["ecs"]["syntheticRolledBack"])

    def test_competing_execution_cannot_continue_same_candidate(self):
        self.configure()
        self.run_command()
        with self.assertRaisesRegex(SourceRejected, "CONTINUATION_CHANGED"):
            self.flow.run(replace(self.scope, execution_id="other"), "START", enabled=True)
        self.assertEqual([], self.port.actions)

    def test_aws_dns_update_requires_exact_transactional_delete_and_create(self):
        calls = []
        dns = SimpleNamespace(change_resource_record_sets=lambda **params:
            (calls.append(params) or {"ChangeInfo": {"Id": "/change/CID"}}))
        port = AwsPromotion(SimpleNamespace(cloud=SimpleNamespace(ec2=None)), dns, None, {"zone_id": "ZTEST"}, None)
        old = {"Name": "sql.demo.internal.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "10.0.0.1"}]}
        target = old | {"ResourceRecords": [{"Value": "10.0.0.2"}]}
        self.assertEqual("CID", port.change_dns(old, target))
        self.assertEqual({"HostedZoneId": "ZTEST", "ChangeBatch": {"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": old}, {"Action": "CREATE", "ResourceRecordSet": target}
        ]}}, calls[0])

    def test_aws_retirement_is_positive_and_checks_evidence_of_incompatible_operations(self):
        self.configure()
        state = self.store.load()
        host = {"State": {"Name": "stopped"}, "StateReason": {"Code": "Server.ScheduledStop"},
                "Tags": [{"Key": k, "Value": v} for k, v in {"Project": "demo", "Role": "sql", "Environment": "dev"}.items()]}
        events = []
        modifications = []
        ec2 = SimpleNamespace(
            describe_instance_status=lambda **_: {"InstanceStatuses": [{"InstanceId": SOURCE.instance_id,
                "AvailabilityZone": SOURCE.availability_zone, "InstanceState": {"Name": "stopped"}, "Events": events}]},
            describe_instance_attribute=lambda **_: {"InstanceId": SOURCE.instance_id,
                                                      "DisableApiTermination": {"Value": False}},
            # Only the filter form: EC2 rejects VolumeIds for a volume that was never modified.
            describe_volumes_modifications=lambda *, Filters: {"VolumesModifications": modifications})
        sources = SimpleNamespace(cloud=SimpleNamespace(ec2=ec2, scope=lambda _: None),
                                  source_host=lambda *_: host, retention=lambda _: state.retention)
        port = AwsPromotion(sources, None, None, {}, None)
        self.assertEqual(SOURCE.instance_id, port.retirement(state, None)["instanceId"])
        events.append({"Code": "instance-reboot"})
        with self.assertRaisesRegex(SourceRejected, "RETIREMENT_ACTION_INCOMPATIBLE"):
            port.retirement(state, None)
        events.clear()
        modifications.append({"VolumeId": SOURCE.data_volume_id, "ModificationState": "optimizing"})
        with self.assertRaisesRegex(SourceRejected, "VOLUME_MODIFICATION_ACTIVE"):
            port.retirement(state, None)
        host["StateReason"]["Code"] = "Client.UserInitiatedShutdown"
        self.assertIsNone(port.retirement(state, None))
