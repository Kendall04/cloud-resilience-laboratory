"""DynamoDB storage for the SQL writer registry, using a low-level SDK client."""

from dataclasses import asdict
import json

from .authority import (
    AuthorityToken, EffectIntent, EffectReceipt, EffectResult, Lease,
    Promotion, RegistryUnavailable, ReplacementHold, ReplacementTarget, RetentionWitness, WriterIdentity, WriterState,
)


WRITER_KEY = "sql-primary"
LIFECYCLE_KEY = "sql-lifecycle"


def key(value):
    return {"writer_key": {"S": value}}


def encode_writer(state):
    data = asdict(state)
    revision = data.pop("revision")
    return {**key(WRITER_KEY), "schema_version": {"N": "2"}, "revision": {"N": str(revision)},
            "state": {"S": json.dumps(data, sort_keys=True, separators=(",", ":"))}}


def decode_intent(raw: dict) -> EffectIntent:
    target = raw["target"]
    return EffectIntent(
        raw["sequence"], raw["action"],
        ReplacementTarget(**target) if "operation_key" in target else WriterIdentity(**target),
        raw["writer_generation"], raw["request_sha256"],
    )


def decode_state(item: dict) -> WriterState:
    if item["writer_key"]["S"] != WRITER_KEY or item["schema_version"]["N"] != "2":
        raise ValueError("Unexpected registry item")
    state = json.loads(item["state"]["S"])
    state["writer"] = WriterIdentity(**state["writer"])
    if state["retention"] is not None:
        witness = state["retention"]
        state["retention"] = RetentionWitness(**{**witness, "writer": WriterIdentity(**witness["writer"])})
    if state["replacement"] is not None:
        raw = state["replacement"]
        if raw.get("promotion"):
            promotion = raw["promotion"]
            raw["promotion"] = Promotion(**{**promotion, "source": WriterIdentity(**promotion["source"]),
                                           "candidate": WriterIdentity(**promotion["candidate"])})
        state["replacement"] = ReplacementHold(**raw)
    state["revision"] = int(item["revision"]["N"])
    if state["lease"] is not None:
        lease = state["lease"]
        state["lease"] = Lease(AuthorityToken(**lease["token"]), lease["expires_at"])
    if state["pending"] is not None:
        state["pending"] = decode_intent(state["pending"])
    if state["last_effect"] is not None:
        receipt = state["last_effect"]
        state["last_effect"] = EffectReceipt(
            receipt["authority_version"], decode_intent(receipt["intent"]),
            EffectResult(receipt["result"]), receipt["dispatch_id"], receipt["evidence_sha256"],
        )
    result = WriterState(**state)
    if (
        result.revision < 1 or type(result.generation) is not int or result.generation < 1
        or type(result.authority_version) is not int or result.authority_version < 0
        or (result.pending is not None and (
            result.lease is None or result.pending.writer_generation != result.generation
        ))
        or (result.pending_dispatch_id is not None and result.pending is None)
        or (result.lease is not None and result.lease.token.version != result.authority_version)
        # Without a lease, a hold is only the candidate a discardCandidate reservation is removing: nothing
        # pending, no promotion, and no token that could act on it again.
        or (result.replacement is not None and result.lease is None and result.replacement.promotion is not None)
        or (result.lifecycle is not None and (
            result.lifecycle not in {"commissioning", "retiring", "retired"} or
            result.lease is not None or result.pending is not None or result.replacement is not None
        ))
        or (result.retention is not None and (
            result.retention.writer != result.writer or result.retention.generation != result.generation
        ))
    ):
        raise ValueError("Invalid registry state")
    return result


class DynamoDbWriterStore:
    def __init__(self, client, table_arn: str):
        self.client = client
        self.table_arn = table_arn

    def load(self) -> WriterState | None:
        try:
            response = self.client.get_item(
                TableName=self.table_arn, Key={"writer_key": {"S": WRITER_KEY}},
                ConsistentRead=True,
            )
            return decode_state(response["Item"]) if "Item" in response else None
        except Exception:
            raise RegistryUnavailable("DynamoDB registry read failed") from None

    def compare_and_set(self, expected_revision: int | None, state: WriterState) -> bool:
        request = {"TableName": self.table_arn, "Item": encode_writer(state), **revision_condition(expected_revision)}
        if expected_revision is None:
            return self.transaction([
                {"ConditionCheck": {"TableName": self.table_arn, "Key": key(LIFECYCLE_KEY),
                                    "ConditionExpression": "attribute_not_exists(writer_key)"}},
                {"Put": request},
            ])
        try:
            self.client.put_item(**request)
        except Exception as error:
            response = getattr(error, "response", None) or {}
            if response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise RegistryUnavailable("DynamoDB registry write failed") from None
        return True

    def transaction(self, operations):
        try:
            self.client.transact_write_items(TransactItems=operations)
        except Exception as error:
            response = getattr(error, "response", None) or {}
            if any(reason.get("Code") == "ConditionalCheckFailed" for reason in response.get("CancellationReasons", [])):
                return False
            # A transport failure may hide a committed write. The caller must read back.
            raise RegistryUnavailable("SQL lifecycle transaction outcome unconfirmed") from None
        return True

    def load_lifecycle(self):
        try:
            response = self.client.get_item(TableName=self.table_arn, Key=key(LIFECYCLE_KEY), ConsistentRead=True)
            if "Item" not in response:
                return None
            item = response["Item"]
            state = json.loads(item["state"]["S"])
            revision = int(item["revision"]["N"])
            if (item["schema_version"]["N"] != "1" or item["writer_key"] != key(LIFECYCLE_KEY)["writer_key"] or revision < 1 or
                    item["status"]["S"] != state["status"] or state["status"] not in {"initializing", "commissioning", "commissioned", "initialFailed", "retiring", "retired",
                                         "discarding", "discarded"}):
                raise ValueError("Invalid lifecycle row")
            return {**state, "revision": revision}
        except Exception:
            raise RegistryUnavailable("SQL lifecycle read failed") from None

    def change_lifecycle(self, prior, following, writer, writer_update=None):
        data = {name: value for name, value in following.items() if name != "revision"}
        item = {**key(LIFECYCLE_KEY), "schema_version": {"N": "1"},
                "revision": {"N": str(following["revision"])}, "status": {"S": data["status"]},
                "state": {"S": json.dumps(data, sort_keys=True, separators=(",", ":"))}}
        writer_condition = {"TableName": self.table_arn,
                            **revision_condition(None if writer is None else writer.revision)}
        writer_operation = ({"ConditionCheck": {**writer_condition, "Key": key(WRITER_KEY)}} if writer_update is None
                            else {"Put": {**writer_condition, "Item": encode_writer(writer_update)}})
        return self.transaction([writer_operation, {"Put": {
            "TableName": self.table_arn, "Item": item,
            **revision_condition(None if prior is None else prior["revision"]),
        }}])


def revision_condition(revision):
    if revision is None:
        return {"ConditionExpression": "attribute_not_exists(writer_key)"}
    return {"ConditionExpression": "#revision = :expected",
            "ExpressionAttributeNames": {"#revision": "revision"},
            "ExpressionAttributeValues": {":expected": {"N": str(revision)}}}
