"""Local lifecycle tests, including a shared authority row and lost effects."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
import json
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_authority_contract import MemoryStore, SOURCE, TARGET, INTENT, TABLE
from scripts.sql_recovery.authority import (
    AuthorityConflict, CommitUncertain, AuthorityToken, Lease, Promotion, RegistryUnavailable, ReplacementHold, SqlWriterAuthority,
    WriterState,
)
from scripts.sql_recovery.check_retired import retired
from scripts.sql_recovery.dynamodb import DynamoDbWriterStore, decode_state, encode_writer
from scripts.sql_recovery.initial import InitialWriter
from scripts.sql_recovery.lifecycle import Lifecycle, request
from scripts.sql_recovery.lifecycle_aws import AwsLifecycle
from scripts.sql_recovery.replacement_sources import SourceRejected


PREFIX = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:"
INITIALIZE = {"operation": "initializeWriter", "requestId": "new-lab"}
RETIRE = {"operation": "retireWriter", "requestId": "remove-lab", "deleteDataVolumes": [SOURCE.data_volume_id]}
INCIDENT = "c" * 64
DISCARD = {"operation": "discardCandidate", "incidentId": INCIDENT}


def candidate_hold(kind="EBS_SNAPSHOT", candidate=None, **changes):
    """A candidate of INCIDENT recorded for removal: abandoned, or awaiting a promotion that cannot fence."""
    candidate = asdict(TARGET) if candidate is None else candidate
    record = {"schema": "sql-replacement-abandoned.v1", "incidentId": INCIDENT, "attemptId": TARGET.provisioning_id,
              "authorityVersion": 1, "writerGeneration": 1, "candidate": candidate}
    return ReplacementHold(INCIDENT, TARGET.provisioning_id, "binding", json.dumps({"kind": kind}),
                           **{"continuation": json.dumps(record), **changes})


class LifecycleStore(MemoryStore):
    row = None
    rendezvous = None

    def load_lifecycle(self):
        with self.lock:
            return self.row

    def change_lifecycle(self, prior, after, writer, updated=None):
        if self.rendezvous:
            self.rendezvous.wait(timeout=5)
        with self.lock:
            if (self.row, self.item) != (prior, writer):
                return False
            self.row = after
            if updated is not None:
                self.item = updated
            if self.lose_ack:
                self.lose_ack = False
                raise RegistryUnavailable("response lost")
            return True


@dataclass(frozen=True)
class Location:
    availability_zone: str = "us-east-1a"
    availability_zone_id: str = "use1-az1"


class ReservingWriter(InitialWriter):
    """The real reservation; the first-writer chain itself is covered by test_initial."""

    def __init__(self, store):
        super().__init__(store, None, SimpleNamespace(adapter=None, cloud=None, eligible_locations=lambda: [Location()]),
                         {}, lambda: 100)

    def run(self, row, command, *, enabled):
        return self.respond(row, "IN_PROGRESS", "FIRST_WRITER_RESERVED", nextCommand="START")


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.store = LifecycleStore()
        self.port = Mock()
        self.port.observed.return_value = False
        self.port.preflight.return_value = True
        self.port.plan.return_value = [{"action": "removeDns"}, {"action": "terminate"}]
        self.port.late_snapshots.return_value = []
        self.lifecycle = Lifecycle(self.store, self.port, "binding", lambda: 100, initial=ReservingWriter(self.store))

    def run_request(self, payload, command="START", enabled=True):
        query = request(payload, PREFIX + "execution", PREFIX)
        return self.lifecycle.run(query, command, enabled=enabled)

    def test_empty_initialize_is_explicit_inhibited_and_reserved_once(self):
        with self.assertRaisesRegex(SourceRejected, "DISABLED"):
            self.run_request(INITIALIZE, enabled=False)
        self.port.assert_not_called()
        result = self.run_request(INITIALIZE)
        self.assertEqual(("IN_PROGRESS", "FIRST_WRITER_RESERVED"), (result["status"], result["code"]))
        self.assertEqual(("initializing", 1), (self.store.row["status"], self.store.row["generation"]))
        self.assertEqual(result, self.run_request(INITIALIZE, "POLL"))
        self.assertEqual(result, self.run_request(INITIALIZE))
        self.port.verify_empty.assert_called_once()
        self.port.dispatch.assert_not_called()
        self.assertIsNone(self.store.load())
        self.assertRegex(result["provisioningId"], r"^sql-initial-[0-9a-f]{40}$")
        with self.assertRaisesRegex(SourceRejected, "ALREADY_RESERVED"):
            self.run_request({**INITIALIZE, "requestId": "conflicting"})

    def test_scheduled_renewal_is_a_fixed_request_that_never_reserves_the_lifecycle(self):
        scheduled = {"operation": "renewWriterTls", "scheduledAt": "2026-11-27T15:00:00Z"}
        self.assertEqual({"operation": "renewWriterTls", "requestId": "scheduled-tls", "deleteDataVolumes": []},
                         request(scheduled, PREFIX + "execution", PREFIX))
        for unexpected in ({**scheduled, "deleteDataVolumes": [SOURCE.data_volume_id]},
                           {"operation": "renewWriterTls", "requestId": "x", "deleteDataVolumes": ["vol-1"]}):
            with self.assertRaisesRegex(SourceRejected, "UNVERIFIED"):
                request(unexpected, PREFIX + "execution", PREFIX)
        with self.assertRaisesRegex(SourceRejected, "LIFECYCLE_INPUT_UNVERIFIED"):
            self.run_request(scheduled)
        self.assertIsNone(self.store.row)
        self.port.assert_not_called()

    def test_existing_writer_or_untracked_partial_provisioning_blocks_initialization(self):
        self.store.item = WriterState(1, SOURCE)
        with self.assertRaisesRegex(SourceRejected, "ALREADY_REGISTERED"):
            self.run_request(INITIALIZE)
        self.port.verify_empty.assert_not_called()
        self.store.item = None
        self.port.verify_empty.side_effect = SourceRejected("LIFECYCLE_SQL_RESOURCES_STILL_PRESENT")
        with self.assertRaisesRegex(SourceRejected, "STILL_PRESENT"):
            self.run_request(INITIALIZE)
        self.assertIsNone(self.store.row)

    def test_lost_reservation_is_read_back_and_only_one_request_wins(self):
        self.store.lose_ack = True
        with self.assertRaises(CommitUncertain):
            self.run_request(INITIALIZE)
        self.assertEqual("FIRST_WRITER_RESERVED", self.run_request(INITIALIZE, "POLL")["code"])
        self.port.verify_empty.assert_called_once()
        self.store.row = None
        self.store.rendezvous = Barrier(2)

        def reserve(tag):
            try:
                return self.run_request({**INITIALIZE, "requestId": tag})["status"]
            except AuthorityConflict:
                return "conflict"

        with ThreadPoolExecutor(2) as executor:
            self.assertCountEqual(["IN_PROGRESS", "conflict"], list(executor.map(reserve, ["first", "second"])))

    def test_retirement_reconciles_lost_effect_and_permanently_seals_authority(self):
        self.store.item = WriterState(1, SOURCE, generation=2)
        self.assertEqual("RETIREMENT_RESERVED", self.run_request(RETIRE)["code"])
        self.assertEqual(("retiring", 1), (self.store.item.lifecycle, self.store.item.authority_version))
        with self.assertRaises(AuthorityConflict):
            SqlWriterAuthority(self.store).acquire("incident", 1, 15, writer=SOURCE, generation=2)
        self.port.dispatch.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.run_request(RETIRE)
        self.assertTrue(self.store.row["pending"])
        for command in ("POLL", "START"):
            self.assertEqual("UNKNOWN", self.run_request(RETIRE, command)["status"])
        self.port.dispatch.assert_called_once()
        self.port.observed.return_value = True
        self.run_request(RETIRE, "POLL", enabled=False)
        self.run_request(RETIRE, enabled=False)
        self.assertEqual("RETIRED", self.run_request(RETIRE, enabled=False)["status"])
        self.assertEqual(("retired", 2), (self.store.item.lifecycle, self.store.item.generation))
        self.port.verify_empty.assert_called_once()
        with self.assertRaisesRegex(SourceRejected, "ALREADY_RESERVED"):
            self.run_request(INITIALIZE)

    def test_a_refused_deletion_is_sent_again_once_its_resource_still_stands_unchanged(self):
        # A dispatch the API refused (AccessDenied) left RETIREMENT_EFFECT_UNCONFIRMED with no way forward.
        now = [100]
        self.lifecycle = Lifecycle(self.store, self.port, "binding", lambda: now[0], initial=ReservingWriter(self.store))
        self.store.item = WriterState(1, SOURCE, generation=2)
        self.run_request(RETIRE)
        self.port.dispatch.side_effect = PermissionError("AccessDenied")
        with self.assertRaises(PermissionError):
            self.run_request(RETIRE)
        now[0] = 399
        self.assertEqual("RETIREMENT_EFFECT_UNCONFIRMED", self.run_request(RETIRE, "POLL")["code"])
        now[0] = 400
        self.port.preflight.return_value = False
        self.assertEqual("RETIREMENT_EFFECT_UNCONFIRMED", self.run_request(RETIRE, "POLL")["code"])
        self.port.preflight.return_value = True
        self.assertEqual("RETIREMENT_EFFECT_NOT_APPLIED", self.run_request(RETIRE, "POLL")["code"])
        self.assertFalse(self.store.row["pending"])
        self.port.dispatch.side_effect = None
        self.assertEqual("RETIREMENT_EFFECT_DISPATCHED", self.run_request(RETIRE)["code"])
        self.assertEqual(2, self.port.dispatch.call_count)

    def test_snapshots_completed_after_the_plan_are_removed_by_the_same_retirement(self):
        self.store.item = WriterState(1, SOURCE, generation=2)
        self.run_request(RETIRE)
        self.port.observed.return_value = True
        late = [{"action": "deleteSnapshot", "snapshot": "snap-0123456789abcdef0"}]
        self.port.late_snapshots.side_effect = [late, []]
        replies = [self.run_request(RETIRE)["code"] for _ in range(4)]
        self.assertEqual(["RETIREMENT_EFFECT_CONFIRMED", "RETIREMENT_EFFECT_CONFIRMED", "RETIREMENT_SNAPSHOTS_ADDED",
                          "RETIREMENT_EFFECT_CONFIRMED"], replies)
        self.assertEqual(late, self.store.row["plan"][2:])
        self.assertEqual("RETIRED", self.run_request(RETIRE)["status"])
        self.port.verify_empty.assert_called_once()

    def test_partial_promotion_and_an_unreconciled_writer_effect_block_retirement(self):
        lease = Lease(AuthorityToken("incident", 1), 101)
        state = WriterState(1, SOURCE, authority_version=1, lease=lease)
        for unsafe in (state, replace(state, pending=INTENT), replace(state, replacement=ReplacementHold(
                "incident", "attempt", "binding", "{}", promotion=object()))):
            self.store.item = unsafe
            with self.assertRaises(SourceRejected):
                self.run_request(RETIRE)
        self.port.plan.assert_not_called()

    def test_prepared_candidate_is_included_and_absent_lab_can_be_sealed(self):
        hold = ReplacementHold("incident", "attempt", "binding", "{}", continuation=json.dumps({
            "attemptId": "attempt", "authorityVersion": 1, "writerGeneration": 1, "candidate": asdict(TARGET)
        }))
        self.store.item = WriterState(1, SOURCE, authority_version=1, lease=Lease(AuthorityToken("incident", 1), 99),
                                      replacement=hold)
        self.run_request({**RETIRE, "deleteDataVolumes": [SOURCE.data_volume_id, TARGET.data_volume_id]})
        self.assertEqual([asdict(SOURCE), asdict(TARGET)], self.port.plan.call_args.args[0])
        self.store.row = self.store.item = None
        self.run_request(INITIALIZE)
        self.port.plan.return_value = []
        request_empty = {**RETIRE, "deleteDataVolumes": []}
        self.run_request(request_empty)
        self.assertEqual("RETIRED", self.run_request(request_empty)["status"])
        self.port.dispatch.assert_not_called()

    def test_discard_removes_only_the_candidate_and_frees_the_writer_for_the_next_incident(self):
        self.store.row = {"query": {"operation": "initializeWriter"}, "binding": "binding", "status": "commissioned",
                          "revision": 4}
        self.store.item = WriterState(1, SOURCE, authority_version=1, lease=Lease(AuthorityToken("incident", 1), 99),
                                      replacement=candidate_hold())
        self.port.discard_plan.return_value = [{"action": "terminate"}, {"action": "deleteVolume"}]
        reserved = self.run_request(DISCARD)
        self.assertEqual(("IN_PROGRESS", "CANDIDATE_DISCARD_RESERVED"), (reserved["status"], reserved["code"]))
        self.port.discard_plan.assert_called_once_with(asdict(TARGET), None)
        self.port.plan.assert_not_called()
        state = self.store.item
        # The ended incident's token has lost its lease; the hold keeps every other replacement out meanwhile.
        self.assertEqual((None, None, 1), (state.lease, state.lifecycle, state.generation))
        self.assertIsNotNone(state.replacement)
        # The reservation must survive the real registry codec (found in AWS on 2026-11-29: it did not).
        self.assertEqual(state, decode_state(encode_writer(state)))
        with self.assertRaises(AuthorityConflict):
            SqlWriterAuthority(self.store).acquire("next", 1, 15, writer=SOURCE, generation=1)
        with self.assertRaisesRegex(SourceRejected, "ALREADY_RESERVED"):
            self.run_request(RETIRE)
        self.port.observed.return_value = True
        self.port.verify_discarded.return_value = []
        for _ in range(3):
            done = self.run_request(DISCARD)
        self.assertEqual(("DISCARDED", "CANDIDATE_DISCARD_CONFIRMED", []),
                         (done["status"], done["code"], done["unregisteredResources"]))
        self.port.verify_discarded.assert_called_once_with(asdict(TARGET), None, SOURCE)
        self.port.verify_empty.assert_not_called()
        state = self.store.item
        self.assertEqual((SOURCE, 1, None, None), (state.writer, state.generation, state.replacement, state.lifecycle))
        self.assertEqual("CANDIDATE_DISCARD_CONFIRMED", self.run_request(DISCARD)["code"])
        # The writer is free again: a new incident acquires it, and a retirement can still follow later.
        token = SqlWriterAuthority(self.store, clock=lambda: 100).acquire("next", 1, 15, writer=SOURCE, generation=1)
        self.assertEqual(2, token.version)
        self.store.item = replace(self.store.item, lease=None)
        self.assertEqual("RETIREMENT_RESERVED", self.run_request(RETIRE)["code"])

    def test_the_registry_codec_admits_an_unleased_hold_only_without_a_promotion(self):
        held = WriterState(1, SOURCE, authority_version=1, replacement=candidate_hold())
        self.assertEqual(held, decode_state(encode_writer(held)))
        promoting = replace(held, replacement=replace(held.replacement, promotion=Promotion(
            SOURCE, 1, TARGET, "fence-source", "{}")))
        with self.assertRaisesRegex(ValueError, "Invalid registry state"):
            decode_state(encode_writer(promoting))

    def test_discard_and_retirement_proceed_once_the_incident_holding_the_lease_has_ended(self):
        # In AWS the discard waited out the incident's 25-minute lease although that execution had already ended.
        statuses = {"incident": "RUNNING"}
        self.lifecycle = Lifecycle(self.store, self.port, "binding", lambda: 50, initial=ReservingWriter(self.store),
                                   execution_status=statuses.get)
        self.store.row = {"query": {"operation": "initializeWriter"}, "binding": "binding", "status": "commissioned",
                          "revision": 4}
        self.store.item = WriterState(1, SOURCE, authority_version=1, lease=Lease(AuthorityToken("incident", 1), 99),
                                      replacement=candidate_hold())
        self.port.discard_plan.return_value = [{"action": "terminate"}]
        with self.assertRaisesRegex(SourceRejected, "WRITER_MUTATION_AUTHORITY_HELD"):
            self.run_request(DISCARD)
        statuses["incident"] = None  # aged out or unknown: still wait for the expiry
        with self.assertRaisesRegex(SourceRejected, "WRITER_MUTATION_AUTHORITY_HELD"):
            self.run_request(DISCARD)
        statuses["incident"] = "SUCCEEDED"
        self.assertEqual("CANDIDATE_DISCARD_RESERVED", self.run_request(DISCARD)["code"])
        self.store.row, self.store.item = None, WriterState(1, SOURCE, lease=Lease(AuthorityToken("other", 0), 99))
        statuses["other"] = "RUNNING"
        with self.assertRaisesRegex(SourceRejected, "WRITER_MUTATION_AUTHORITY_HELD"):
            self.run_request(RETIRE)
        statuses["other"] = "FAILED"
        self.assertEqual("RETIREMENT_RESERVED", self.run_request(RETIRE)["code"])

    def test_discard_needs_a_candidate_that_never_reached_promotion_and_keeps_the_writer_volume(self):
        lease = Lease(AuthorityToken("incident", 1), 99)
        base = WriterState(1, SOURCE, authority_version=1, lease=lease)
        unsafe = (base, replace(base, replacement=candidate_hold(), pending=INTENT),
                  replace(base, replacement=candidate_hold(), lease=Lease(AuthorityToken("incident", 1), 101)),
                  replace(base, replacement=candidate_hold(promotion=object())),
                  replace(base, replacement=candidate_hold(continuation=None)),
                  replace(base, replacement=candidate_hold(candidate={**asdict(TARGET), "data_volume_id": SOURCE.data_volume_id})),
                  replace(base, replacement=candidate_hold("ORIGINAL_VOLUME")))
        for state in unsafe:
            self.store.item = state
            with self.assertRaises(SourceRejected):
                self.run_request(DISCARD)
        self.port.discard_plan.assert_not_called()
        # An original-volume candidate holds the writer's own data volume: it is kept, never deleted.
        for data in (None, SOURCE.data_volume_id):
            self.store.row = None
            self.store.item = replace(base, replacement=candidate_hold(
                "ORIGINAL_VOLUME", {**asdict(TARGET), "data_volume_id": data}))
            self.run_request(DISCARD)
            self.assertEqual(SOURCE.data_volume_id, self.port.discard_plan.call_args.args[1])

    def test_teardown_receipt_requires_transactional_retired_rows(self):
        client = Mock()
        store = DynamoDbWriterStore(client, TABLE)
        state = WriterState(10, SOURCE, generation=2, lifecycle="retiring")
        row = dict(revision=5, status="retired", query={"operation": "retireWriter"}, cursor=1, plan=[{}], pending=False)
        store.change_lifecycle({"revision": 4}, row, state, replace(state, revision=11, lifecycle="retired"))
        writes = client.transact_write_items.call_args.kwargs["TransactItems"]
        self.assertEqual({"N": "10"}, writes[0]["Put"]["ExpressionAttributeValues"][":expected"])
        items = [{"Item": writes[index]["Put"]["Item"]} for index in (1, 0)]
        self.assertTrue(retired(items))
        lifecycle = items[0]["Item"]
        lifecycle["state"]["S"] = json.dumps({**row, "pending": True})
        self.assertFalse(retired(items))

    def test_lifecycle_row_round_trips_through_the_stored_item(self):
        # DynamoDB returns writer_key as {"S": ...}; the row written by a transition must load back.
        client = Mock()
        store = DynamoDbWriterStore(client, TABLE)
        row = dict(revision=1, status="initializing", query={"operation": "initializeWriter"}, pending=None)
        store.change_lifecycle(None, row, None)
        put = next(op["Put"] for op in client.transact_write_items.call_args.kwargs["TransactItems"] if "Put" in op)
        client.get_item.return_value = {"Item": put["Item"]}
        self.assertEqual({**row, "revision": 1}, store.load_lifecycle())
        client.get_item.return_value = {"Item": {**put["Item"], "writer_key": {"S": "sql-primary"}}}
        with self.assertRaises(RegistryUnavailable):
            store.load_lifecycle()

    def test_operator_input_rejects_other_executions_or_unapproved_ids(self):
        for payload, execution in ((INITIALIZE, PREFIX + "another:workflow"),
                                   ({**INITIALIZE, "writer": asdict(SOURCE)}, PREFIX + "valid"),
                                   ({**RETIRE, "deleteDataVolumes": ["vol-wildcard"]}, PREFIX + "valid")):
            with self.assertRaises(SourceRejected):
                request(payload, execution, PREFIX)


class RetirementPortTests(unittest.TestCase):
    def setUp(self):
        self.promotion = Mock()
        self.promotion.sources.locations.return_value = [SimpleNamespace(availability_zone="us-east-1a", vpc_id="vpc-1")]
        self.promotion.sources.snapshots = SimpleNamespace(
            TARGET_TAG="SqlSnapshotTarget", TARGET_VALUE="dev-active-sql-data",
            MARKER_TAG="SqlSnapshotPolicy", MARKER_VALUE="dev-sql-data",
            SOURCE_TAGS={"Project": "demo", "Environment": "dev", "Role": "sql-data"})
        self.port = AwsLifecycle(self.promotion)
        self.port.inventory = Mock(return_value=([], [], [], None))
        self.port.policy_snapshots = Mock(return_value=[])

    def test_detached_approved_inventory_required_before_deletion(self):
        self.port.inventory.return_value = ([], [{"VolumeId": SOURCE.data_volume_id}], [], None)
        with self.assertRaisesRegex(SourceRejected, "DELETION_APPROVAL_REQUIRED"):
            self.port.plan([], [], None)
        self.port.disk = Mock(return_value={"State": "in-use", "Attachments": [{"InstanceId": SOURCE.instance_id}]})
        with self.assertRaisesRegex(SourceRejected, "ATTACHMENT_UNVERIFIED"):
            self.port.plan([], [SOURCE.data_volume_id], None)
        with self.assertRaisesRegex(SourceRejected, "VOLUME_NOT_DETACHED"):
            self.port.preflight({"action": "deleteVolume", "volume": SOURCE.data_volume_id})
        self.promotion.ec2.delete_volume.assert_not_called()

    def test_a_writer_ec2_no_longer_lists_is_retired_only_once_its_root_is_gone(self):
        # Observed in AWS on 2026-11-29: an hour after termination EC2 no longer lists the writer, and retireWriter
        # stopped with LIFECYCLE_HOST_IDENTITY_UNVERIFIED, leaving no exit for the escalated incident.
        self.promotion.sources.source_host.return_value = None
        identity = {**asdict(SOURCE), "data_volume_id": None}  # The data volume has its own approval checks.
        self.promotion.sources.cloud.disk.return_value = {"VolumeId": SOURCE.root_volume_id}
        with self.assertRaisesRegex(SourceRejected, "LIFECYCLE_HOST_IDENTITY_UNVERIFIED"):
            self.port.plan([identity], [], None)
        self.promotion.sources.cloud.disk.return_value = None
        self.assertEqual([{"action": "terminate", "identity": identity, "confirmedTerminated": True},
                          {"action": "waitForRootRelease", "volume": SOURCE.root_volume_id}],
                         self.port.plan([identity], [], None))
        # Outside a retirement a missing host is never assumed terminated.
        with self.assertRaisesRegex(SourceRejected, "LIFECYCLE_HOST_IDENTITY_UNVERIFIED"):
            self.port.host(identity)
        # A retirement resumed more than an hour after its terminate (review finding) reads the same way.
        effect = {"action": "terminate", "identity": identity, "confirmedTerminated": False}
        self.assertTrue(self.port.observed(effect))
        self.assertFalse(self.port.preflight(effect))
        self.promotion.sources.cloud.disk.return_value = {"VolumeId": SOURCE.root_volume_id}
        with self.assertRaisesRegex(SourceRejected, "LIFECYCLE_HOST_IDENTITY_UNVERIFIED"):
            self.port.observed(effect)

    def test_full_retirement_deletes_the_policy_snapshots_after_the_volumes_and_seals_only_when_none_remain(self):
        snapshot = {"SnapshotId": "snap-0123456789abcdef0", "State": "pending", "Tags": [
            {"Key": "SqlSnapshotPolicy", "Value": "dev-sql-data"}, {"Key": "Environment", "Value": "dev"}]}
        self.port.policy_snapshots.return_value = [snapshot]
        plan = self.port.plan([], [], None)
        self.assertEqual([{"action": "deleteSnapshot", "snapshot": snapshot["SnapshotId"]}], plan)
        with self.assertRaisesRegex(SourceRejected, "STILL_PRESENT"):
            self.port.verify_empty()
        # A pending point is waited for; a completed one with the policy's own tags is deleted exactly once.
        self.assertFalse(self.port.observed(plan[0]))
        self.assertFalse(self.port.preflight(plan[0]))
        snapshot["State"] = "completed"
        self.assertTrue(self.port.preflight(plan[0]))
        self.port.dispatch(plan[0])
        self.promotion.ec2.delete_snapshot.assert_called_once_with(SnapshotId=snapshot["SnapshotId"])
        snapshot["Tags"] = [{"Key": "Environment", "Value": "dev"}]
        with self.assertRaisesRegex(SourceRejected, "SNAPSHOT_IDENTITY_UNVERIFIED"):
            self.port.preflight(plan[0])
        self.port.policy_snapshots.return_value = []
        self.assertTrue(self.port.observed(plan[0]))
        self.assertEqual([], self.port.late_snapshots(plan))
        self.port.verify_empty()

    def test_unregistered_root_from_partial_bootstrap_blocks_recommission_and_retirement(self):
        self.port.inventory.return_value = ([], [], [{"VolumeId": SOURCE.root_volume_id}], None)
        with self.assertRaisesRegex(SourceRejected, "STILL_PRESENT"):
            self.port.verify_empty()
        with self.assertRaisesRegex(SourceRejected, "UNREGISTERED_SQL_ROOT"):
            self.port.plan([], [], None)

    def test_termination_requires_positive_state_and_root_removal(self):
        self.port.host = Mock(return_value={"State": {"Name": "stopped"}})
        effect = {"action": "terminate", "identity": asdict(SOURCE), "confirmedTerminated": False}
        self.assertFalse(self.port.observed(effect))
        self.port.host.return_value = {"State": {"Name": "terminated"}}
        self.assertTrue(self.port.observed(effect))
        root = {"action": "waitForRootRelease", "volume": SOURCE.root_volume_id}
        self.port.cloud.disk.return_value = {"VolumeId": SOURCE.root_volume_id}
        self.assertFalse(self.port.observed(root))
        self.assertFalse(self.port.preflight(root))
        self.port.cloud.disk.return_value = None
        self.assertTrue(self.port.observed(root))

    def candidate(self, state, *volumes):
        self.port.candidate_host = Mock(return_value={"State": {"Name": state}, "BlockDeviceMappings": [
            {"Ebs": {"VolumeId": TARGET.root_volume_id, "DeleteOnTermination": True}},
            *[{"Ebs": {"VolumeId": volume, "DeleteOnTermination": False}} for volume in volumes]]})
        self.port.ec2.describe_instance_attribute.return_value = {
            "InstanceId": TARGET.instance_id, "DisableApiTermination": {"Value": False}}
        self.port.ec2.describe_volumes_modifications.return_value = {"VolumesModifications": []}

    def test_volume_modifications_are_listed_by_filter_because_ec2_rejects_an_unmodified_id(self):
        # Observed in AWS on 2026-11-29: VolumeIds=[never-modified] raises InvalidVolumeModification.NotFound.
        self.port.ec2.describe_volumes_modifications.reset_mock()
        self.port.ec2.describe_volumes_modifications.return_value = {"VolumesModifications": []}
        self.port.check_volume_modification(TARGET.data_volume_id)
        self.port.ec2.describe_volumes_modifications.assert_called_once_with(
            Filters=[{"Name": "volume-id", "Values": [TARGET.data_volume_id]}])

    def test_discard_terminates_the_candidate_and_deletes_only_a_volume_created_for_it(self):
        created = asdict(TARGET)
        self.candidate("running", TARGET.data_volume_id)
        self.port.disk = Mock(return_value={"State": "in-use", "Attachments": [{"InstanceId": TARGET.instance_id}]})
        plan = self.port.discard_plan(created, None)
        self.assertEqual(["terminate", "waitForRootRelease", "removeSelector", "deleteVolume"],
                         [effect["action"] for effect in plan])
        self.assertEqual({TARGET.data_volume_id}, {effect["volume"] for effect in plan[2:]})
        # The writer keeps serving: a discard never checks or drains ECS.
        self.assertTrue(self.port.preflight(plan[0]))
        self.port.inventory.assert_not_called()
        self.port.dispatch(plan[0])
        self.promotion.ec2.terminate_instances.assert_called_once_with(InstanceIds=[TARGET.instance_id])
        # Once EC2 no longer lists the terminated candidate, that absence is its termination.
        self.port.candidate_host.return_value = None
        self.assertTrue(self.port.observed(plan[0]))

    def test_discard_keeps_the_writer_volume_and_releases_it_only_from_a_stopped_candidate(self):
        original = {**asdict(TARGET), "data_volume_id": None}
        self.candidate("running", SOURCE.data_volume_id)
        with self.assertRaisesRegex(SourceRejected, "CANDIDATE_MUST_BE_STOPPED"):
            self.port.discard_plan(original, SOURCE.data_volume_id)
        self.candidate("stopped", SOURCE.data_volume_id)
        plan = self.port.discard_plan(original, SOURCE.data_volume_id)
        self.assertEqual(["terminate", "waitForRootRelease"], [effect["action"] for effect in plan])
        # A disk the candidate would delete with itself, or one it should not hold, stops the discard.
        self.port.candidate_host.return_value["BlockDeviceMappings"].append(
            {"Ebs": {"VolumeId": "vol-0123456789abcdef9", "DeleteOnTermination": False}})
        with self.assertRaisesRegex(SourceRejected, "DISK_RETENTION_UNVERIFIED"):
            self.port.discard_plan(original, SOURCE.data_volume_id)
        self.promotion.ec2.terminate_instances.assert_not_called()

    def test_a_finished_discard_proves_the_candidate_gone_and_reports_leftovers(self):
        self.port.candidate_host = Mock(return_value=None)
        self.port.cloud.disk.return_value = None
        self.port.disk = Mock(return_value={"State": "available", "Attachments": []})
        self.promotion.sources.cloud.instances.return_value = [{"InstanceId": SOURCE.instance_id}]
        self.promotion.ec2.describe_volumes.return_value = {"Volumes": [
            {"VolumeId": SOURCE.data_volume_id}, {"VolumeId": "vol-0123456789abcdef9"}]}
        leftovers = self.port.verify_discarded({**asdict(TARGET), "data_volume_id": None}, SOURCE.data_volume_id, SOURCE)
        self.assertEqual(["vol-0123456789abcdef9"], leftovers)
        self.port.disk.return_value = {"State": "in-use", "Attachments": [{"InstanceId": TARGET.instance_id}]}
        with self.assertRaisesRegex(SourceRejected, "WRITER_DATA_VOLUME_NOT_RETAINED"):
            self.port.verify_discarded({**asdict(TARGET), "data_volume_id": None}, SOURCE.data_volume_id, SOURCE)

    def test_exact_stopped_writer_plan_drains_dns_before_termination_and_data_deletion(self):
        identity = asdict(SOURCE)
        record = {"ResourceRecords": [{"Value": "10.0.0.11"}]}
        self.port.inventory.return_value = ([{"InstanceId": SOURCE.instance_id}],
                                            [{"VolumeId": SOURCE.data_volume_id}],
                                            [{"VolumeId": SOURCE.root_volume_id}], record)
        self.port.host = Mock(return_value={
            "State": {"Name": "stopped"}, "PrivateIpAddress": "10.0.0.11",
            "BlockDeviceMappings": [
                {"Ebs": {"VolumeId": SOURCE.root_volume_id, "DeleteOnTermination": True}},
                {"Ebs": {"VolumeId": SOURCE.data_volume_id, "DeleteOnTermination": False}},
            ],
        })
        self.port.disk = Mock(return_value={"State": "in-use", "Attachments": [
            {"InstanceId": SOURCE.instance_id, "DeleteOnTermination": False, "State": "attached"},
        ]})
        self.port.ec2.describe_instance_attribute.return_value = {
            "InstanceId": SOURCE.instance_id, "DisableApiTermination": {"Value": False},
        }
        self.port.ec2.describe_volumes_modifications.return_value = {"VolumesModifications": []}
        plan = self.port.plan([identity], [SOURCE.data_volume_id], WriterState(1, SOURCE))
        self.assertEqual(["removeDns", "terminate", "waitForRootRelease", "removeSelector", "deleteVolume"],
                         [effect["action"] for effect in plan])
        self.port.host.return_value["State"]["Name"] = "running"
        with self.assertRaisesRegex(SourceRejected, "HOST_MUST_BE_STOPPED"):
            self.port.plan([identity], [SOURCE.data_volume_id], WriterState(1, SOURCE))
