"""Operator-only ingress through the existing Standard workflow and gateway."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from .authority import AuthorityConflict, CommitUncertain, RegistryUnavailable
from .dynamodb import DynamoDbWriterStore
from .initial import InitialWriter
from .maintenance import TlsMaintenance
from .monitor import TLS_KEY, Monitor, epoch, execution_absent
from .lifecycle import Lifecycle, request, result
from .lifecycle_aws import AwsLifecycle
from .promotion_aws import AwsPromotion
from .replacement_gateway import tls_authorization_writer
from .replacement_sources import SourceRejected, Sources, require
from .service import digest


def observed_expiry(dynamodb, table, state):
    """The current writer's certificate expiry from the daily observation; never estimated or inherited."""
    item = dynamodb.get_item(TableName=table, Key={"writer_key": {"S": TLS_KEY}}, ConsistentRead=True).get("Item") or {}
    scope = f"{state.generation}:{state.writer.instance_id}"
    if item.get("writer_scope", {}).get("S") != scope or "last_certificate" not in item:
        return None
    certificate = json.loads(item["last_certificate"]["S"])
    return epoch(certificate["notAfter"]) if certificate else None


def executions(session, config, store):
    """Coordinator executions of this state machine; an aged-out or unknown execution has no status."""
    monitor = Monitor(store, session.client("stepfunctions", config=config),
                      os.environ["SQL_RECOVERY_EXECUTION_PREFIX"], time.time)

    def status(arn):
        try:
            return monitor.execution(arn)["status"]
        except Exception as error:
            if execution_absent(error):
                return None
            raise
    return monitor, status


def continue_incident(query, execution, command, enabled, session, config):
    """An operator continuation of an ended incident under that incident's own authority token."""
    from .continuation import IncidentContinuation, IncidentJournal
    from .replacement_gateway import bind_promotion, bind_replacement
    from .service import read_request

    incident = query["requestId"]
    require(re.fullmatch(r"[0-9a-f]{64}", incident), "LIFECYCLE_INPUT_UNVERIFIED")
    table, prefix = os.environ["SQL_RECOVERY_TABLE_ARN"], os.environ["SQL_RECOVERY_EXECUTION_PREFIX"]
    dynamodb = session.client("dynamodb", config=config)
    store = DynamoDbWriterStore(dynamodb, table)
    monitor, execution_status = executions(session, config, store)

    def scope_for(item, owner):
        # The original EventBridge event is the ended execution's own input; the diagnosis is in the journal.
        diagnosis = json.loads(item["diagnosis"])
        payload = {"event": json.loads(monitor.execution(owner)["input"]), "diagnosis": diagnosis, "executionId": owner}
        return read_request(payload, os.environ["SQL_RECOVERY_ACCOUNT"], os.environ["AWS_REGION"], prefix,
                            int(os.environ["SQL_RECOVERY_INCIDENT_SECONDS"]), time.time(),
                            replacement=diagnosis.get("disposition") == "escalate")

    def service(scope):
        # The incident's own service or guest-reboot reconciliation, wired as the service gateway does.
        from botocore.config import Config

        from .instance import InstanceRecovery
        from .service import ServiceRecovery
        from .service_gateway import AwsInstancePort, AwsServicePort

        ssm = session.client("ssm", config=config)
        observer = session.client("lambda", config=Config(retries={"total_max_attempts": 1}, connect_timeout=2,
                                                           read_timeout=21))
        observer_arn = os.environ["SQL_RECOVERY_OBSERVER_ARN"]
        if scope.strategy == "rebootGuest":
            document, version = os.environ["SQL_RECOVERY_REBOOT_DOCUMENT"], os.environ["SQL_RECOVERY_REBOOT_VERSION"]
            port = AwsInstancePort(ssm, observer, observer_arn, document, version, time.time,
                                   os.environ["SQL_RECOVERY_HOST_DOCUMENT"], os.environ["SQL_RECOVERY_HOST_VERSION"])
            return InstanceRecovery(store, port, document, version, time.time).reconcile(scope)
        document, version = os.environ["SQL_RECOVERY_DOCUMENT"], os.environ["SQL_RECOVERY_DOCUMENT_VERSION"]
        port = AwsServicePort(ssm, observer, observer_arn, document, version, time.time)
        return ServiceRecovery(store, port, document, version, time.time).reconcile(scope)

    flow = None
    coordinator, settings = bind_replacement(store, session, config,
                                             verify_incident=lambda scope: flow.claimed(execution)(scope))
    flow = IncidentContinuation(store, IncidentJournal(dynamodb, table), execution_status, scope_for,
                                time.time, replacement=coordinator,
                                promotion=bind_promotion(coordinator, settings, session, config), service=service)
    try:
        return flow.run(incident, execution, command,
                        enabled=enabled and os.environ.get("SQL_REPLACEMENT_ENABLED") == "true",
                        promotion_enabled=os.environ.get("SQL_PROMOTION_ENABLED") == "true")
    except CommitUncertain:
        raise
    except AuthorityConflict:
        # A refused authority change is final for this request: the continuation never retries it blindly.
        raise SourceRejected("CONTINUATION_AUTHORITY_CHANGED") from None


def run_lifecycle(event, session, config):
    query = None
    try:
        query = request(event["input"], event["execution"], os.environ["SQL_RECOVERY_EXECUTION_PREFIX"])
        command = event["command"]
        require(command in {"START", "POLL"}, "LIFECYCLE_COMMAND_UNVERIFIED")
        enabled = os.environ.get("SQL_LIFECYCLE_ENABLED") == "true"
        if not os.environ.get("SQL_REPLACEMENT_MANIFEST_SHA256"):
            return result("BLOCKED", "SQL_STORAGE_BINDING_NOT_INSTALLED", query)
        if query["operation"] == "continueIncident":
            return continue_incident(query, event["execution"], command, enabled, session, config)
        raw = Path(__file__).with_name("replacement-manifest.json").read_bytes()
        require(sha256(raw).hexdigest() == os.environ["SQL_REPLACEMENT_MANIFEST_SHA256"], "LIFECYCLE_MANIFEST_CHANGED")
        settings = json.loads(raw)
        endpoints = settings.get("promotion")
        require(endpoints and endpoints.get("zone_id"), "PRIVATE_SQL_ZONE_BINDING_UNAVAILABLE")
        settings["deployment"].update({field: os.environ[f"SQL_REPLACEMENT_{field.upper()}"]
                                       for field in ("document_name", "document_version", "document_sha256")})
        import ebs_snapshots
        import recovery_adapter
        from recovery_aws import AwsRecovery
        from tls_steps import TlsTransport

        cloud = AwsRecovery.from_session(session, os.environ["AWS_REGION"])
        sources = Sources(cloud, recovery_adapter, ebs_snapshots, settings, time.time)
        dns = session.client("route53", config=config)
        port = AwsLifecycle(AwsPromotion(sources, dns, session.client("ecs", config=config), endpoints, None))
        table = os.environ["SQL_RECOVERY_TABLE_ARN"]
        dynamodb = session.client("dynamodb", config=config)
        store = DynamoDbWriterStore(dynamodb, table)
        binding = digest([table, settings["deployment"]["account_id"], settings["deployment"]["region"],
                          settings["deployment"]["vpc_id"], settings["deployment"]["data_key_arn"],
                          settings["locations"], endpoints])
        settings["probe_secret"] = {"secretArn": os.environ["SQL_REPLACEMENT_PROBE_SECRET_ARN"],
                                    "versionId": os.environ["SQL_REPLACEMENT_PROBE_SECRET_VERSION"]}
        initial = None
        if settings.get("tls_plan"):
            initial = InitialWriter(store, recovery_adapter.DynamoReceipts(dynamodb, table), sources, settings, time.time,
                                    tls_transport=TlsTransport(session.client("lambda", config=config), dynamodb, table),
                                    persist_tls_authorization=tls_authorization_writer(dynamodb, table, recovery_adapter),
                                    dns=dns, zone=endpoints["zone_id"])
        if query["operation"] == "renewWriterTls":
            require(settings.get("tls_plan"), "TLS_PLAN_BINDING_UNAVAILABLE")
            maintenance = TlsMaintenance(
                store, recovery_adapter.DynamoReceipts(dynamodb, table), sources, settings, time.time,
                tls_transport=TlsTransport(session.client("lambda", config=config), dynamodb, table),
                persist_tls_authorization=tls_authorization_writer(dynamodb, table, recovery_adapter),
                certificate=lambda state: observed_expiry(dynamodb, table, state),
                renew_days=int(os.environ.get("SQL_TLS_RENEW_DAYS", "30")),
                execution_status=executions(session, config, store)[1])
            return maintenance.run(command, enabled=os.environ.get("SQL_TLS_MAINTENANCE_ENABLED") == "true",
                                   execution=event["execution"])
        # Discard and retirement may proceed once the incident execution holding the lease has ended.
        lifecycle = Lifecycle(store, port, binding, time.time, initial=initial,
                              execution_status=executions(session, config, store)[1])
        return lifecycle.run(query, command, enabled=enabled, execution=event["execution"])
    except SourceRejected as error:
        return result("BLOCKED", str(error), query)
    except RegistryUnavailable:
        return result("UNKNOWN", "LIFECYCLE_AUTHORITY_UNCONFIRMED", query, nextCommand="POLL")
    except (KeyError, TypeError, ValueError) as error:
        code = str(error)
        if re.fullmatch(r"[A-Z0-9_]{1,96}", code):
            return result("BLOCKED", code, query)
        return result("BLOCKED", "LIFECYCLE_BINDING_UNVERIFIED", query)
    except Exception:
        return result("UNKNOWN", "LIFECYCLE_READBACK_REQUIRED", query, nextCommand="POLL")
