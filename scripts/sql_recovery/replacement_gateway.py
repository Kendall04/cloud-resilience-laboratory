"""Bind the reviewed technical adapter to the existing recovery Lambda."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from .authority import AuthorityConflict, CommitUncertain, RegistryUnavailable
from .promotion import PromotionCoordinator
from .promotion_aws import AwsPromotion
from .promotion_storage import BackupPromotion, RuntimeActivationPromotion
from .replacement import ReplacementCoordinator
from .replacement_sources import SourceRejected, Sources, require
from .service import wire_writer


def tls_authorization_writer(dynamodb, table_arn, adapter):
    """Create-only issuer authorization projection; a lost acknowledgement is settled by exact readback."""
    def persist(projection):
        ref = projection["authorizationRef"]
        key = {"S": f"sql-tls-auth#{sha256(ref.encode()).hexdigest()}"}
        item = {"writer_key": key, "schema_version": {"N": "1"}, "authorization": {"S": adapter.canonical(projection)}}
        try:
            dynamodb.put_item(TableName=table_arn, Item=item, ConditionExpression="attribute_not_exists(writer_key)")
        except Exception:
            observed = dynamodb.get_item(TableName=table_arn, Key={"writer_key": key}, ConsistentRead=True).get("Item")
            require(observed == item, "TLS_AUTHORIZATION_UNCONFIRMED")
    return persist


def bind_replacement(store, session, config, *, verify_incident=None):
    """The coordinator bound to the reviewed manifest. By default an incident is claimed by its own execution."""
    import ebs_snapshots
    import recovery_adapter
    from recovery_aws import AwsRecovery
    from tls_steps import TlsTransport

    path = Path(__file__).with_name("replacement-manifest.json")
    manifest = path.read_bytes()
    manifest_hash = sha256(manifest).hexdigest()
    require(manifest_hash == os.environ["SQL_REPLACEMENT_MANIFEST_SHA256"], "REPLACEMENT_MANIFEST_CHANGED")
    settings = json.loads(manifest)
    document = {field: os.environ[f"SQL_REPLACEMENT_{field.upper()}"]
                for field in ("document_name", "document_version", "document_sha256")}
    settings["deployment"].update(document)
    cloud = AwsRecovery.from_session(session, os.environ["AWS_REGION"])
    sources = Sources(cloud, recovery_adapter, ebs_snapshots, settings, time.time)
    dynamodb = session.client("dynamodb", config=config)
    table_arn = os.environ["SQL_RECOVERY_TABLE_ARN"]
    receipts = recovery_adapter.DynamoReceipts(dynamodb, table_arn)
    probe = {"secretArn": os.environ["SQL_REPLACEMENT_PROBE_SECRET_ARN"],
             "versionId": os.environ["SQL_REPLACEMENT_PROBE_SECRET_VERSION"]}
    settings["probe_secret"] = probe

    persist_tls_authorization = tls_authorization_writer(dynamodb, table_arn, recovery_adapter)

    def journal_claim(scope):
        key = {"S": f"sql-incident#{scope.incident_id}"}
        row = dynamodb.get_item(TableName=table_arn, Key={"writer_key": key}, ConsistentRead=True).get("Item", {})
        return (row.get("writer_key"), row.get("incident_id"), row.get("execution_id"),
                row.get("incident_status")) == (key, {"S": scope.incident_id}, {"S": scope.execution_id},
                                                 {"S": "inProgress"})

    tls = TlsTransport(session.client("lambda", config=config), dynamodb, table_arn) if settings.get("tls_plan") else None
    coordinator = ReplacementCoordinator(store, receipts, sources, recovery_adapter.digest([manifest_hash, document, probe]),
                                         time.time, verify_incident=verify_incident or journal_claim, tls_transport=tls,
                                         persist_tls_authorization=persist_tls_authorization)
    return coordinator, settings


def bind_promotion(coordinator, settings, session, config):
    """The promotion flow on the same coordinator, or None without the manifest's promotion binding."""
    promotion = settings.get("promotion")
    if not promotion:
        return None
    from botocore.config import Config

    adapter = coordinator.b
    observer = session.client("lambda", config=Config(retries={"total_max_attempts": 1},
                                                       connect_timeout=2, read_timeout=27))

    def verify_application(state, request, tasks, private_address):
        nonce = adapter.digest([request.incident_id, state.generation])
        payload = dict(operation="verifySqlPromotion", writer=wire_writer(state.writer),
                       generation=state.generation, authorityVersion=state.authority_version,
                       address=private_address, nonce=nonce, tasks=tasks)
        reply = observer.invoke(FunctionName=os.environ["SQL_RECOVERY_OBSERVER_ARN"],
                                InvocationType="RequestResponse", Payload=adapter.canonical(payload).encode())
        with reply["Payload"] as body:
            result = json.loads(body.read(4097))
        if reply.get("FunctionError") or reply["StatusCode"] != 200 or not isinstance(result, dict):
            return None
        if (result.get("status"), result.get("nonce"), result.get("taskCount"), result.get("syntheticRolledBack")) != (
                "verified", nonce, len(tasks), True) or type(result.get("recoveredDataDecrypted")) is not bool:
            return None
        return {"taskCount": len(tasks), "syntheticRolledBack": True,
                "recoveredDataDecrypted": result["recoveredDataDecrypted"]}

    secret = settings.get("runtime_secret")
    port = AwsPromotion(coordinator.sources, session.client("route53", config=config), session.client("ecs", config=config),
                        promotion, verify_application, backups=BackupPromotion(),
                        activation=RuntimeActivationPromotion(secret) if secret else None)
    return PromotionCoordinator(coordinator, port)


def run_replacement(event, scope, operation, store, session, config):
    from recovery_aws import Rejected, Unavailable

    try:
        coordinator, settings = bind_replacement(store, session, config)
        enabled = os.environ["SQL_REPLACEMENT_ENABLED"] == "true"
        if operation == "recordSqlRetention":
            # Lambda invoke authorization is the operator boundary. All identity and evidence are read here.
            state = coordinator.authority.state()
            witness = coordinator.sources.retention(state)
            coordinator.authority.record_retention(state, witness)
            return {"schema": "sql-retention.v1", "status": "RECORDED", "writerGeneration": state.generation}
        if operation == "openReplacement":
            if not enabled:
                return coordinator.reply(scope, "BLOCKED", "REPLACEMENT_DISABLED")
            return coordinator.open(scope)
        if operation == "runPromotion":
            flow = bind_promotion(coordinator, settings, session, config)
            if flow is None:
                return coordinator.reply(scope, "BLOCKED", "PROMOTION_BINDING_UNAVAILABLE")
            return flow.run(scope, event["command"], enabled=enabled and os.environ.get("SQL_PROMOTION_ENABLED") == "true")
        return coordinator.invoke(scope, event["adapterOperation"], event["command"], enabled=enabled)
    except (CommitUncertain, RegistryUnavailable, Unavailable):
        status, code = "UNKNOWN", "REPLACEMENT_READBACK_UNCONFIRMED"
    except (SourceRejected, Rejected) as error:
        status, code = "BLOCKED", str(error)
        if not re.fullmatch(r"[A-Z0-9_]{1,96}", code):
            code = "REPLACEMENT_SCOPE_UNVERIFIED"
    except AuthorityConflict:
        status, code = "UNKNOWN", "REPLACEMENT_AUTHORITY_UNCONFIRMED"
    except Exception:
        status, code = "UNKNOWN", "REPLACEMENT_EVIDENCE_UNCONFIRMED"
    if scope is None:
        return {"schema": "sql-retention.v1", "status": status, "code": code}
    reply = {"schema": "sql-replacement.v1", "incidentId": scope.incident_id, "status": status, "code": code}
    if operation in {"runReplacement", "runPromotion"} and status == "UNKNOWN":
        reply["nextCommand"] = "POLL"
    return reply
