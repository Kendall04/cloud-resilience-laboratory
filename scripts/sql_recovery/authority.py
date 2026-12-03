"""Conditional ownership and write-ahead intent for a single SQL writer."""

from dataclasses import dataclass, replace
from enum import Enum
import re
import time
from typing import Callable, Protocol


class AuthorityConflict(RuntimeError):
    """The request cannot make the requested transition."""


class CommitUncertain(AuthorityConflict):
    """Inspect the registry and reconcile before issuing a remote mutation."""


class RegistryUnavailable(RuntimeError):
    """The backing store did not return a usable result."""


@dataclass(frozen=True)
class WriterIdentity:
    instance_id: str
    availability_zone: str
    provisioning_id: str
    root_volume_id: str
    data_volume_id: str

    def __post_init__(self):
        if not re.fullmatch(r"i-[0-9a-f]{17}", self.instance_id):
            raise ValueError("Invalid EC2 instance ID")
        if not re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9][a-z]", self.availability_zone):
            raise ValueError("Invalid Availability Zone")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.provisioning_id):
            raise ValueError("Invalid bootstrap attempt ID")
        if self.root_volume_id == self.data_volume_id or any(
            not re.fullmatch(r"vol-[0-9a-f]{17}", volume) for volume in (self.root_volume_id, self.data_volume_id)
        ):
            raise ValueError("Invalid or overlapping EBS volume IDs")


@dataclass(frozen=True)
class AuthorityToken:
    execution_id: str
    version: int


@dataclass(frozen=True)
class Lease:
    token: AuthorityToken
    expires_at: int


@dataclass(frozen=True)
class ReplacementTarget:
    """An authorized B operation target, including resources not allocated yet."""

    operation_key: str
    authorization_ref: str
    provisioning_id: str
    availability_zone_id: str
    resources: dict[str, str | int]
    instance_id: str | None = None
    data_volume_id: str | None = None

    def __post_init__(self):
        if (not re.fullmatch(r"sql-operation#[a-f0-9]{64}", self.operation_key) or
                not evidence_digest(self.authorization_ref) or
                not re.fullmatch(r"[a-z0-9-]+-az[0-9]+", self.availability_zone_id) or
                not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.provisioning_id) or
                not self.resources or any(not ((type(value) is str and value) or
                                               (key == "sourceGeneration" and type(value) is int and value > 0))
                                          for key, value in self.resources.items()) or
                (self.instance_id is not None and self.resources.get("instanceId") != self.instance_id) or
                (self.data_volume_id is not None and self.resources.get("dataVolumeId") != self.data_volume_id)):
            raise ValueError("Invalid replacement effect target")


@dataclass(frozen=True)
class RetentionWitness:
    account: str
    region: str
    vpc: str
    generation: int
    writer: WriterIdentity
    zone_id: str
    data_created_at: str
    data_snapshot_id: str
    data_key_arn: str
    observed_at: int
    private_ipv4: str | None = None


@dataclass(frozen=True)
class Promotion:
    source: WriterIdentity
    source_generation: int
    candidate: WriterIdentity
    step: str
    evidence: str


PROMOTION_STEPS = ("fence-source", "verify-recovery-point", "activate-sql-runtime", "connect-sql-runtime",
                   "publish-sql-writer", "commit-writer", "verify-ecs", "retire-old-dlm", "select-backup-volume",
                   "start-sql-backups", "confirm-ecs", "complete")


@dataclass(frozen=True)
class ReplacementHold:
    incident_id: str
    attempt_id: str
    binding_digest: str
    plan: str
    continuation: str | None = None
    promotion: Promotion | None = None


@dataclass(frozen=True)
class EffectIntent:
    sequence: int
    action: str
    target: WriterIdentity | ReplacementTarget
    writer_generation: int
    request_sha256: str

    def __post_init__(self):
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError("Invalid effect sequence")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", self.action):
            raise ValueError("Invalid effect action")
        if not isinstance(self.target, (WriterIdentity, ReplacementTarget)):
            raise ValueError("Invalid effect target")
        if type(self.writer_generation) is not int or self.writer_generation < 1:
            raise ValueError("Invalid effect writer generation")
        if not evidence_digest(self.request_sha256):
            raise ValueError("Invalid effect request digest")


class EffectResult(str, Enum):
    APPLIED = "applied"
    NOT_APPLIED = "not-applied"


@dataclass(frozen=True)
class EffectCheck:
    token: AuthorityToken
    writer: WriterIdentity
    writer_generation: int
    intent: EffectIntent
    dispatch_id: str | None
    evidence_sha256: str


@dataclass(frozen=True)
class EffectReceipt:
    authority_version: int
    intent: EffectIntent
    result: EffectResult
    dispatch_id: str | None
    evidence_sha256: str


@dataclass(frozen=True)
class FenceCheck:
    token: AuthorityToken
    source: WriterIdentity
    source_generation: int
    candidate: WriterIdentity
    evidence_sha256: str


@dataclass(frozen=True)
class WriterState:
    revision: int
    writer: WriterIdentity
    generation: int = 1
    authority_version: int = 0
    lease: Lease | None = None
    pending: EffectIntent | None = None
    pending_dispatch_id: str | None = None
    last_effect: EffectReceipt | None = None
    last_fence_sha256: str | None = None
    activated_at: int = 0
    retention: RetentionWitness | None = None
    replacement: ReplacementHold | None = None
    last_promotion: str | None = None
    lifecycle: str | None = None


class WriterStore(Protocol):
    def load(self) -> WriterState | None: ...

    def compare_and_set(self, expected_revision: int | None, state: WriterState) -> bool: ...


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AuthorityConflict(message)


def evidence_digest(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


class SqlWriterAuthority:
    """The store serializes registry changes. Verifiers attest external effects.

    Verifiers are trusted, read-only integrations configured by the caller.
    Reconciliation requires a final effect and exclusion of any delayed dispatch.
    Fencing requires durable exclusion of the source writer.
    """

    def __init__(
        self,
        store: WriterStore,
        *,
        clock: Callable[[], float] = time.time,
        verify_effect: Callable[[EffectCheck], EffectResult | None] | None = None,
        verify_fence: Callable[[FenceCheck], bool] | None = None,
    ):
        self.store = store
        self.clock = clock
        self.verify_effect = verify_effect
        self.verify_fence = verify_fence

    def state(self) -> WriterState:
        state = self.store.load()
        if state is None:
            raise AuthorityConflict("SQL writer has not been registered")
        return state

    def _commit(
        self, previous: WriterState | None, replacement: WriterState, *, dispatch: bool = False
    ) -> WriterState:
        try:
            written = self.store.compare_and_set(
                previous.revision if previous is not None else None, replacement
            )
        except RegistryUnavailable:
            # Even if readback shows the intent, another identical caller could
            # have written it and already received the single dispatch permit.
            if not dispatch:
                try:
                    if self.store.load() == replacement:
                        return replacement
                except RegistryUnavailable:
                    pass
            raise CommitUncertain("Registry write unconfirmed; reconcile by readback") from None

        require(written, "Registry changed concurrently")
        return replacement

    def _change(
        self, state: WriterState, *, dispatch: bool = False, **changes
    ) -> WriterState:
        replacement = replace(state, revision=state.revision + 1, **changes)
        return self._commit(state, replacement, dispatch=dispatch)

    def register_initial(self, writer: WriterIdentity) -> WriterState:
        """Register an explicitly commissioned writer before enabling clients."""
        require(isinstance(writer, WriterIdentity), "Invalid writer identity")
        current = self.store.load()
        if current is not None:
            require(current.lifecycle is None and current.generation == 1 and current.writer == writer,
                    "Writer already registered")
            return current
        return self._commit(None, WriterState(revision=1, writer=writer, activated_at=int(self.clock())))

    def acquire(
        self, execution_id: str, expected_version: int, lease_seconds: int, *,
        writer: WriterIdentity, generation: int,
    ) -> AuthorityToken:
        """Use the authority version pinned at incident admission for every retry."""
        require(
            isinstance(execution_id, str) and
            re.fullmatch(r"[A-Za-z0-9:/_.-]{1,256}", execution_id) is not None,
            "Invalid execution identity",
        )
        require(type(expected_version) is int and expected_version >= 0, "Invalid authority version")
        require(type(lease_seconds) is int and lease_seconds > 0, "Invalid authority duration")
        state = self.state()
        require(state.lifecycle is None, "Writer lifecycle is reserved")
        require(type(generation) is int and state.generation == generation and state.writer == writer,
                "Stale writer identity or generation")
        now = int(self.clock())
        token = AuthorityToken(execution_id, expected_version + 1)
        if state.lease is not None and state.lease.token == token:
            require(now < state.lease.expires_at, "Authority expired")
            return token

        require(state.authority_version == expected_version, "Stale authority version")
        require(state.replacement is None, "Replacement requires reconciliation or promotion")
        require(state.pending is None, "Pending effect requires reconciliation")
        require(state.lease is None or now >= state.lease.expires_at, "Another execution owns authority")
        self._change(state, authority_version=token.version, lease=Lease(token, now + lease_seconds))
        return token

    def _owner(self, state: WriterState, token: AuthorityToken, *, live: bool = True) -> Lease:
        lease = state.lease
        if lease is None or lease.token != token:
            raise AuthorityConflict("Execution does not own authority")
        if live:
            require(self.clock() < lease.expires_at, "Authority expired")
        return lease

    def release(self, token: AuthorityToken) -> WriterState:
        state = self.state()
        self._owner(state, token)
        require(state.pending is None, "Pending effect requires reconciliation")
        require(state.replacement is None, "Replacement requires reconciliation or promotion")
        return self._change(state, lease=None)

    def record_retention(self, expected: WriterState, witness: RetentionWitness) -> WriterState:
        require(expected.lifecycle is None and expected.pending is None and expected.replacement is None and
                (expected.lease is None or self.clock() >= expected.lease.expires_at), "Writer has protected work")
        require(witness.writer == expected.writer and witness.generation == expected.generation,
                "Retention witness scope changed")
        if expected.retention == witness:
            return expected
        return self._change(expected, retention=witness)

    def reserve_replacement(self, expected: WriterState, token: AuthorityToken, hold: ReplacementHold,
                            expires_at: int) -> WriterState:
        require(expected.lifecycle is None and expected.authority_version + 1 == token.version and expected.pending is None and
                expected.replacement is None and (expected.lease is None or self.clock() >= expected.lease.expires_at)
                and self.clock() < expires_at, "Replacement admission changed")
        return self._change(expected, authority_version=token.version, lease=Lease(token, expires_at), replacement=hold)

    def replacement_checkpoint(self, token: AuthorityToken, hold: ReplacementHold, continuation: str):
        state = self.state()
        self._owner(state, token, live=False)
        require(state.pending is None and state.replacement == hold, "Replacement checkpoint changed")
        if hold.continuation == continuation:
            return state
        require(hold.continuation is None, "Replacement checkpoint already recorded")
        return self._change(state, replacement=replace(hold, continuation=continuation))

    def reserve_promotion(self, expected: WriterState, token: AuthorityToken, promotion: Promotion,
                          expires_at: int) -> WriterState:
        """Reserve the existing candidate and open a separate, bounded mutation window."""
        self._owner(expected, token, live=False)
        hold = expected.replacement
        require(hold is not None and hold.continuation is not None and hold.promotion is None and
                expected.pending is None and promotion.source == expected.writer and
                promotion.source_generation == expected.generation and
                promotion.candidate.instance_id != expected.writer.instance_id and
                promotion.step == "fence-source" and self.clock() < expires_at,
                "Promotion reservation changed")
        return self._change(expected, lease=Lease(token, expires_at), replacement=replace(hold, promotion=promotion))

    def reopen_promotion(self, expected: WriterState, token: AuthorityToken, expires_at: int) -> WriterState:
        """Give a verified continuation of a terminal execution a new, bounded window for the same promotion.

        Only the expiry changes: the token, the candidate, the step and every settled effect stay as they were,
        and nothing may be pending.
        """
        lease = self._owner(expected, token, live=False)
        hold = expected.replacement
        now = self.clock()
        require(hold is not None and hold.promotion is not None and hold.promotion.step != "complete" and
                expected.pending is None and now >= lease.expires_at and now < expires_at,
                "Promotion reopening changed")
        return self._change(expected, lease=Lease(token, expires_at))

    def update_promotion(self, expected: WriterState, token: AuthorityToken, promotion: Promotion,
                         *, commit_fence: str | None = None, retention: RetentionWitness | None = None) -> WriterState:
        self._owner(expected, token, live=False)
        hold = expected.replacement
        previous = hold.promotion if hold else None
        require(previous is not None and expected.pending is None and
                (previous.source, previous.source_generation, previous.candidate) ==
                (promotion.source, promotion.source_generation, promotion.candidate) and
                previous.step in PROMOTION_STEPS[:-1] and
                PROMOTION_STEPS[PROMOTION_STEPS.index(previous.step) + 1] == promotion.step and
                (commit_fence is not None) == (previous.step == "commit-writer"), "Promotion changed")
        changes = {"replacement": replace(hold, promotion=promotion)}
        if commit_fence is not None:
            self._owner(expected, token)
            require(expected.writer == previous.source and expected.generation == previous.source_generation and
                    previous.step == "commit-writer" and evidence_digest(commit_fence), "Writer commitment changed")
            check = FenceCheck(token, previous.source, previous.source_generation, previous.candidate, commit_fence)
            require(self.verify_fence is not None and self.verify_fence(check) is True,
                    "Promotion requires verified source fencing")
            changes.update(writer=previous.candidate, generation=previous.source_generation + 1,
                           last_fence_sha256=commit_fence, activated_at=int(self.clock()), retention=None)
        if retention is not None:
            require(previous.step == "select-backup-volume" and retention.writer == expected.writer and
                    retention.generation == expected.generation,
                    "Promoted retention scope changed")
            changes["retention"] = retention
        return self._change(expected, **changes)

    def finish_promotion(self, expected: WriterState, token: AuthorityToken, receipt: str) -> WriterState:
        self._owner(expected, token, live=False)
        promotion = expected.replacement.promotion if expected.replacement else None
        require(promotion is not None and promotion.step == "complete" and expected.pending is None and
                expected.writer == promotion.candidate and expected.generation == promotion.source_generation + 1 and
                expected.retention is not None, "Promotion remains incomplete")
        return self._change(expected, replacement=None, lease=None, last_promotion=receipt)

    def withdraw_promotion(self, expected: WriterState, token: AuthorityToken) -> WriterState:
        """Give back a promotion that never fenced its source: the candidate awaits promotion again.

        Only the first step qualifies, with nothing pending and no fence effect settled for this token, so no
        promotion effect has been applied. The candidate can then be promoted later, discarded or retired.
        """
        self._owner(expected, token, live=False)
        hold, last = expected.replacement, expected.last_effect
        require(hold is not None and hold.promotion is not None and hold.promotion.step == "fence-source" and
                expected.pending is None and
                (last is None or last.authority_version != token.version or last.intent.action != "fence-source"),
                "Promotion withdrawal changed")
        return self._change(expected, replacement=replace(hold, promotion=None))

    def abandon_unlaunched_replacement(self, token: AuthorityToken, hold: ReplacementHold):
        state = self.state()
        self._owner(state, token, live=False)
        last = state.last_effect
        require(state.replacement == hold and hold.continuation is None and state.pending is None and
                (last is None or last.authority_version != token.version or
                 (last.intent.action == "launch-sql-candidate" and last.result == EffectResult.NOT_APPLIED)),
                "A candidate or unreconciled work may exist")
        return self._change(state, replacement=None, lease=None)

    def begin_effect(self, token: AuthorityToken, intent: EffectIntent) -> None:
        """A confirmed return grants one dispatch. Retries grant no new permit."""
        state = self.state()
        lease = self._owner(state, token)
        require(state.pending is None, "Pending effect requires reconciliation")
        require(state.generation == intent.writer_generation, "Stale writer generation")
        hold = state.replacement
        replacement_effect = (hold is not None and isinstance(intent.target, ReplacementTarget) and
                              intent.target.provisioning_id == hold.attempt_id)
        require((hold is None and isinstance(intent.target, WriterIdentity)) or
                (replacement_effect and (hold.continuation is None or
                 (hold.promotion is not None and intent.action == hold.promotion.step))),
                "Effect does not belong to the current replacement")
        previous = state.last_effect
        last_sequence = (
            previous.intent.sequence if previous and previous.authority_version == token.version else 0
        )
        require(intent.sequence == last_sequence + 1, "Effect sequence is stale or out of order")
        self._change(state, dispatch=True, pending=intent)
        require(self.clock() < lease.expires_at, "Authority expired after recording intent")

    def record_dispatch(
        self, token: AuthorityToken, intent: EffectIntent, dispatch_id: str
    ) -> WriterState:
        """Bind a known remote ID to the intent without settling the effect."""
        state = self.state()
        self._owner(state, token, live=False)
        require(state.pending == intent, "Effect is not pending for this execution")
        require(
            isinstance(dispatch_id, str) and re.fullmatch(r"[A-Za-z0-9:/_.-]{1,256}", dispatch_id) is not None,
            "Invalid remote dispatch identity",
        )
        if state.pending_dispatch_id == dispatch_id:
            return state
        require(state.pending_dispatch_id is None, "Remote dispatch identity already recorded")
        return self._change(state, pending_dispatch_id=dispatch_id)

    def reconcile_effect(
        self, token: AuthorityToken, intent: EffectIntent, evidence_sha256: str, *, release: bool = False
    ) -> WriterState:
        """Record a terminal observation, including after expiry, without issuing work."""
        state = self.state()
        self._owner(state, token, live=False)
        require(state.pending == intent, "Effect is not pending for this execution")
        require(evidence_digest(evidence_sha256), "Invalid effect evidence reference")
        require(not release or state.replacement is None, "Replacement requires reconciliation or promotion")
        check = EffectCheck(
            token, state.writer, state.generation, intent, state.pending_dispatch_id, evidence_sha256
        )
        result = self.verify_effect(check) if self.verify_effect is not None else None
        if not isinstance(result, EffectResult):
            raise AuthorityConflict("Effect or dispatch exclusion is unverified")
        receipt = EffectReceipt(token.version, intent, result, state.pending_dispatch_id, evidence_sha256)
        return self._change(state, pending=None, pending_dispatch_id=None, last_effect=receipt,
                            lease=None if release else state.lease)
