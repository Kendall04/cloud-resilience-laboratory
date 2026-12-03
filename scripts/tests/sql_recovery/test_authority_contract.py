"""Offline authority and DynamoDB wire contract tests."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sys
from threading import Barrier, Lock
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from scripts.sql_recovery.authority import (
    PROMOTION_STEPS, AuthorityConflict, AuthorityToken, CommitUncertain, EffectCheck, EffectIntent, EffectResult,
    FenceCheck, Promotion, RegistryUnavailable, ReplacementHold, SqlWriterAuthority, WriterIdentity, WriterState,
)
from scripts.sql_recovery.dynamodb import DynamoDbWriterStore


SOURCE = WriterIdentity("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary", "vol-0123456789abcdef0", "vol-2123456789abcdef0")
TARGET = WriterIdentity("i-123456789abcdef01", "us-east-1b", "bootstrap-replacement", "vol-123456789abcdef01", "vol-3123456789abcdef0")
EVIDENCE = "a" * 64
REQUEST = "b" * 64
INTENT = EffectIntent(1, "start-sql", SOURCE, 1, REQUEST)
TABLE = "arn:aws:dynamodb:us-east-1:111122223333:table/demo-dev-data-sql-writer-authority"


class MemoryStore:
    def __init__(self):
        self.item = None
        self.lock = Lock()
        self.barrier = None
        self.lose_ack = False

    def load(self):
        with self.lock:
            return self.item

    def compare_and_set(self, expected_revision, state):
        if self.barrier is not None:
            self.barrier.wait(timeout=5)
        with self.lock:
            if (self.item.revision if self.item is not None else None) != expected_revision:
                return False
            self.item = state
            if self.lose_ack:
                self.lose_ack = False
                raise RegistryUnavailable("response lost after commit")
            return True


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.now = 100
        self.authority = SqlWriterAuthority(self.store, clock=lambda: self.now)

    def acquire(self):
        self.authority.register_initial(SOURCE)
        return self.authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1)

    def race(self, calls):
        self.store.barrier = Barrier(len(calls))

        def attempt(call):
            try:
                call()
                return "accepted"
            except AuthorityConflict:
                return "blocked"

        try:
            with ThreadPoolExecutor(max_workers=len(calls)) as pool:
                return list(pool.map(attempt, calls))
        finally:
            self.store.barrier = None

    def test_first_writer_is_explicit_and_conditional(self):
        with self.assertRaisesRegex(AuthorityConflict, "not been registered"):
            self.authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1)
        results = self.race([
            lambda: self.authority.register_initial(SOURCE),
            lambda: self.authority.register_initial(TARGET),
        ])
        self.assertCountEqual(results, ["accepted", "blocked"])
        observed = self.authority.state()
        self.assertEqual((observed.generation, observed.authority_version), (1, 0))
        self.assertFalse(observed.lease)
        self.assertEqual(self.authority.register_initial(observed.writer), observed)
        other = TARGET if observed.writer == SOURCE else SOURCE
        with self.assertRaisesRegex(AuthorityConflict, "already registered"):
            self.authority.register_initial(other)

    def test_acquisition_has_one_winner_for_concurrent_executions(self):
        self.authority.register_initial(SOURCE)
        results = self.race([
            lambda: self.authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1),
            lambda: self.authority.acquire("execution-two", 0, 10, writer=SOURCE, generation=1),
        ])
        self.assertCountEqual(results, ["accepted", "blocked"])
        state = self.authority.state()
        self.assertEqual((state.generation, state.authority_version), (1, 1))

    def test_retry_reuses_live_authority_without_extending_it_or_reopening_after_release(self):
        token = self.acquire()
        self.assertEqual(self.authority.acquire("execution-one", 0, 100, writer=SOURCE, generation=1), token)
        self.assertEqual(self.authority.state().lease.expires_at, 110)
        self.authority.release(token)
        with self.assertRaisesRegex(AuthorityConflict, "Stale"):
            self.authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1)
        replacement = self.authority.acquire("execution-two", 1, 10, writer=SOURCE, generation=1)
        with self.assertRaisesRegex(AuthorityConflict, "does not own"):
            self.authority.release(token)
        self.assertEqual(self.authority.state().lease.token, replacement)

    def test_duplicate_intent_grants_one_dispatch_and_never_reopens_final_sequence(self):
        token = self.acquire()
        results = self.race([lambda: self.authority.begin_effect(token, INTENT)] * 2)
        self.assertCountEqual(results, ["accepted", "blocked"])
        recovery = SqlWriterAuthority(
            self.store, clock=lambda: self.now,
            verify_effect=lambda check: EffectResult.APPLIED if check == EffectCheck(
                token, SOURCE, 1, INTENT, None, EVIDENCE
            ) else None,
        )
        final = recovery.reconcile_effect(token, INTENT, EVIDENCE)
        self.assertIs(final.last_effect.result, EffectResult.APPLIED)
        with self.assertRaisesRegex(AuthorityConflict, "stale or out of order"):
            self.authority.begin_effect(token, INTENT)
        with self.assertRaisesRegex(AuthorityConflict, "stale or out of order"):
            self.authority.begin_effect(token, replace(INTENT, sequence=3))
        self.authority.begin_effect(token, replace(INTENT, sequence=2))
        with self.assertRaisesRegex(AuthorityConflict, "not pending"):
            recovery.reconcile_effect(token, INTENT, EVIDENCE)

    def test_dispatch_readback_records_exact_remote_identity_without_unlocking(self):
        token = self.acquire()
        self.authority.begin_effect(token, INTENT)
        self.store.lose_ack = True
        recorded = self.authority.record_dispatch(token, INTENT, "ssm-command-1")
        self.assertEqual(recorded.pending_dispatch_id, "ssm-command-1")
        self.assertEqual(self.authority.record_dispatch(token, INTENT, "ssm-command-1"), recorded)
        with self.assertRaisesRegex(AuthorityConflict, "already recorded"):
            self.authority.record_dispatch(token, INTENT, "ssm-command-2")
        with self.assertRaisesRegex(AuthorityConflict, "Pending"):
            self.authority.release(token)
        verified = SqlWriterAuthority(
            self.store, clock=lambda: self.now,
            verify_effect=lambda check: EffectResult.APPLIED if check == EffectCheck(
                token, SOURCE, 1, INTENT, "ssm-command-1", EVIDENCE
            ) else None,
        )
        final = verified.reconcile_effect(token, INTENT, EVIDENCE)
        self.assertEqual(final.last_effect.dispatch_id, "ssm-command-1")
        self.assertIsNone(final.pending_dispatch_id)

    def test_expired_authority_blocks_until_pending_effect_is_reconciled(self):
        token = self.acquire()
        self.authority.begin_effect(token, INTENT)
        with self.assertRaisesRegex(AuthorityConflict, "Pending"):
            self.authority.release(token)
        self.now = 110
        with self.assertRaisesRegex(AuthorityConflict, "expired"):
            self.authority.begin_effect(token, replace(INTENT, sequence=2))
        with self.assertRaisesRegex(AuthorityConflict, "Pending"):
            self.authority.acquire("execution-two", 1, 10, writer=SOURCE, generation=1)
        with self.assertRaisesRegex(AuthorityConflict, "unverified"):
            self.authority.reconcile_effect(token, INTENT, EVIDENCE)

        verified = SqlWriterAuthority(
            self.store, clock=lambda: self.now, verify_effect=lambda _: EffectResult.NOT_APPLIED
        )
        self.assertIs(verified.reconcile_effect(token, INTENT, EVIDENCE).last_effect.result,
                      EffectResult.NOT_APPLIED)
        successor = self.authority.acquire("execution-two", 1, 10, writer=SOURCE, generation=1)
        self.assertEqual(successor.version, 2)
        with self.assertRaisesRegex(AuthorityConflict, "does not own"):
            self.authority.begin_effect(token, INTENT)
        self.authority.begin_effect(successor, INTENT)

    def test_expired_clean_authority_cannot_dispatch_or_release_after_takeover(self):
        token = self.acquire()
        self.now = 110
        with self.assertRaisesRegex(AuthorityConflict, "expired"):
            self.authority.release(token)
        successor = self.authority.acquire("execution-two", 1, 10, writer=SOURCE, generation=1)
        self.assertEqual(successor.version, 2)
        with self.assertRaisesRegex(AuthorityConflict, "does not own"):
            self.authority.begin_effect(token, INTENT)

    def test_lost_acknowledgement_never_grants_dispatch_even_if_intent_was_written(self):
        token = self.acquire()
        self.store.lose_ack = True
        with self.assertRaises(CommitUncertain):
            self.authority.begin_effect(token, INTENT)
        self.assertEqual(self.authority.state().pending, INTENT)
        with self.assertRaisesRegex(AuthorityConflict, "Pending"):
            self.authority.begin_effect(token, INTENT)

    def test_lost_registry_ack_is_reconciled_for_non_dispatch_transitions(self):
        self.store.lose_ack = True
        registered = self.authority.register_initial(SOURCE)
        self.assertEqual(registered.generation, 1)
        self.store.lose_ack = True
        token = self.authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1)
        self.assertEqual(self.authority.state().lease.token, token)
        self.store.lose_ack = True
        self.assertIsNone(self.authority.release(token).lease)

    def committing(self):
        """A reserved promotion advanced to commit-writer, where the writer record changes."""
        token = AuthorityToken("execution-one", 1)
        writer = self.authority.register_initial(SOURCE)
        hold = ReplacementHold("e" * 64, TARGET.provisioning_id, "b" * 64, "{}")
        self.authority.reserve_replacement(writer, token, hold, 200)
        hold = self.authority.replacement_checkpoint(token, hold, "{}").replacement
        state = self.authority.reserve_promotion(self.authority.state(), token,
                                                 Promotion(SOURCE, 1, TARGET, "fence-source", "{}"), 200)
        for step in PROMOTION_STEPS[1:PROMOTION_STEPS.index("commit-writer") + 1]:
            state = self.authority.update_promotion(state, token, Promotion(SOURCE, 1, TARGET, step, "{}"))
        return token, state, Promotion(SOURCE, 1, TARGET, "verify-ecs", "{}")

    def test_the_writer_changes_only_with_the_verified_fence_of_its_promotion(self):
        token, state, verified = self.committing()
        with self.assertRaisesRegex(AuthorityConflict, "verified source fencing"):
            self.authority.update_promotion(state, token, verified, commit_fence=EVIDENCE)
        authority = SqlWriterAuthority(
            self.store, clock=lambda: self.now,
            verify_fence=lambda check: check == FenceCheck(token, SOURCE, 1, TARGET, EVIDENCE),
        )
        with self.assertRaisesRegex(AuthorityConflict, "verified source fencing"):
            authority.update_promotion(state, token, verified, commit_fence="c" * 64)
        with self.assertRaisesRegex(AuthorityConflict, "Promotion changed"):
            authority.update_promotion(state, token, verified)
        self.assertEqual((SOURCE, 1), (authority.state().writer, authority.state().generation))
        promoted = authority.update_promotion(state, token, verified, commit_fence=EVIDENCE)
        self.assertEqual((promoted.writer, promoted.generation, promoted.last_fence_sha256), (TARGET, 2, EVIDENCE))

    def test_the_writer_commit_loses_to_a_change_made_while_its_fence_was_verified(self):
        token, state, verified = self.committing()

        def fence_readback(_):
            current = self.store.load()
            self.store.compare_and_set(current.revision, replace(current, revision=current.revision + 1))
            return True

        authority = SqlWriterAuthority(self.store, clock=lambda: self.now, verify_fence=fence_readback)
        with self.assertRaisesRegex(AuthorityConflict, "concurrently"):
            authority.update_promotion(state, token, verified, commit_fence=EVIDENCE)
        self.assertEqual((SOURCE, 1), (authority.state().writer, authority.state().generation))


class FakeDynamoDb:
    def __init__(self):
        self.requests = []
        self.item = None
        self.error = None

    def get_item(self, **request):
        self.requests.append(request)
        return {} if self.item is None else {"Item": self.item}

    def put_item(self, **request):
        self.requests.append(request)
        if self.error:
            raise self.error
        self.item = request["Item"]

    def transact_write_items(self, **request):
        self.requests.append(request)
        if self.error:
            raise self.error
        self.item = request["TransactItems"][1]["Put"]["Item"]


class TransactionConditionFailed(Exception):
    response = {"Error": {"Code": "TransactionCanceledException"},
                "CancellationReasons": [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}]}


class DynamoDbStoreTests(unittest.TestCase):
    def test_wire_requests_use_exact_key_consistent_reads_and_revision_conditions(self):
        client = FakeDynamoDb()
        store = DynamoDbWriterStore(client, TABLE)
        self.assertIsNone(store.load())
        self.assertEqual(client.requests[-1], dict(
            TableName=TABLE, Key={"writer_key": {"S": "sql-primary"}}, ConsistentRead=True
        ))
        first = WriterState(revision=1, writer=SOURCE)
        self.assertTrue(store.compare_and_set(None, first))
        reservation, create = client.requests[-1]["TransactItems"]
        self.assertEqual(reservation["ConditionCheck"]["Key"], {"writer_key": {"S": "sql-lifecycle"}})
        self.assertEqual(create["Put"]["ConditionExpression"], "attribute_not_exists(writer_key)")
        authority = SqlWriterAuthority(store, clock=lambda: 100, verify_effect=lambda _: EffectResult.APPLIED)
        token = authority.acquire("execution-one", 0, 10, writer=SOURCE, generation=1)
        self.assertEqual(client.requests[-1]["ExpressionAttributeValues"], {":expected": {"N": "1"}})
        self.assertEqual(client.requests[-1]["ConditionExpression"], "#revision = :expected")
        authority.begin_effect(token, INTENT)
        self.assertEqual(store.load().pending, INTENT)
        authority.record_dispatch(token, INTENT, "ssm-command-1")
        self.assertEqual(store.load().pending_dispatch_id, "ssm-command-1")
        confirmed = authority.reconcile_effect(token, INTENT, EVIDENCE)
        self.assertEqual(store.load(), confirmed)

    def test_conditional_failure_and_unknown_result_have_different_meanings(self):
        client = FakeDynamoDb()
        store = DynamoDbWriterStore(client, TABLE)
        client.error = TransactionConditionFailed()
        self.assertFalse(store.compare_and_set(None, WriterState(revision=1, writer=SOURCE)))
        client.error = TimeoutError()
        with self.assertRaises(RegistryUnavailable):
            store.compare_and_set(None, WriterState(revision=1, writer=SOURCE))

    def test_malformed_item_cannot_be_mistaken_for_an_empty_registry(self):
        client = FakeDynamoDb()
        client.item = {"writer_key": {"S": "sql-primary"}}
        with self.assertRaises(RegistryUnavailable):
            DynamoDbWriterStore(client, TABLE).load()
