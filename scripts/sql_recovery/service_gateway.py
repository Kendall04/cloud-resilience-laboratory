"""AWS transport for the narrowly scoped SQL service recovery gateway."""

from datetime import datetime, UTC
import json
import os
import re
import time

from .dynamodb import DynamoDbWriterStore
from .instance import Host, InstanceRecovery
from .service import CommandReceipt, ObservationUnavailable, ServiceRecovery, Verification, instant, read_request, wire_writer


PLUGIN = "startSqlService"
REASONS = {
    "started": {"service-active"},
    "already-running": {"service-already-active"},
    "start-failed": {"service-start-failed"},
    "blocked": {"dispatch-window-closed", "backup-not-idle", "storage-unverified", "service-state-unconfirmed",
                "host-exclusion-unconfirmed"},
    "unknown": {"systemd-result-unconfirmed", "host-readback-unconfirmed"},
}


def valid_command_id(command_id):
    return isinstance(command_id, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", command_id
    ) is not None


class AwsServicePort:
    plugin = PLUGIN
    schema = "sql-service-start.v1"
    reasons = REASONS
    comment_prefix = "sql-service-start:"

    def __init__(self, ssm, lambda_client, observer, document, version, clock):
        self.ssm, self.lambda_client, self.observer = ssm, lambda_client, observer
        self.document, self.version, self.clock = document, version, clock

    def verify(self, request, *, passive=False, authority_version=None, control_only=False):
        try:
            response = self.lambda_client.invoke(
                FunctionName=self.observer, InvocationType="RequestResponse",
                Payload=json.dumps({
                    "operation": "verifySqlWriter", "writer": wire_writer(request.writer),
                    "writerGeneration": request.generation,
                    "authorityVersion": request.token.version if authority_version is None else authority_version,
                    "observeWithoutAuthority": passive, "controlOnly": control_only,
                }).encode(),
            )
            with response["Payload"] as stream:
                payload = stream.read(8193)
            if response.get("StatusCode") != 200 or response.get("FunctionError") or len(payload) > 8192:
                raise ValueError("Observer response unavailable")
            value = json.loads(payload)
            return Verification(value["infrastructureReady"] is True, value["sql"]["outcome"], value["sql"]["code"],
                                value.get("ec2"), value.get("identityVerified") is True,
                                value.get("dataVolumeVerified") is True, value.get("nativeRecoveryConfigured") is True)
        except Exception:
            raise ObservationUnavailable("Independent SQL verification unavailable") from None

    def comment(self, intent):
        return self.comment_prefix + intent.request_sha256

    def dispatch(self, request, intent, extra=None):
        try:
            parameters = {
                "InstanceId": [request.writer.instance_id], "ProvisioningId": [request.writer.provisioning_id],
                "DataVolumeId": [request.writer.data_volume_id], "DispatchBefore": [str(request.dispatch_before)],
            }
            response = self.ssm.send_command(
                DocumentName=self.document, DocumentVersion=self.version, InstanceIds=[request.writer.instance_id],
                Comment=self.comment(intent), TimeoutSeconds=30, MaxConcurrency="1", MaxErrors="0",
                Parameters={**parameters, **(extra or {})},
            )
            command_id = response["Command"]["CommandId"]
            if valid_command_id(command_id):
                return command_id
        except Exception:
            pass
        raise ObservationUnavailable("SSM dispatch outcome unconfirmed")

    def discover(self, request, intent):
        earliest = datetime.fromtimestamp(request.assessed_at - 1, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        result = self.ssm.list_command_invocations(
            InstanceId=request.writer.instance_id, MaxResults=25,
            Filters=[{"key": "InvokedAfter", "value": earliest}, {"key": "DocumentName", "value": self.document}],
        )
        if result.get("NextToken"):
            return None
        matches = [item["CommandId"] for item in result["CommandInvocations"]
                   if item["InstanceId"] == request.writer.instance_id and item["DocumentName"] == self.document
                   and item["Comment"] == self.comment(intent)]
        return matches[0] if len(matches) == 1 else None

    def receipt_matches(self, result, request):
        return (result["schema"], result["instanceId"], result["provisioningId"], result["dataVolumeId"]) == (
            self.schema, request.writer.instance_id, request.writer.provisioning_id, request.writer.data_volume_id
        )

    def receipt(self, request, intent, command_id):
        try:
            command_id = command_id or self.discover(request, intent)
            if not valid_command_id(command_id):
                return None
            invocation = self.ssm.get_command_invocation(
                CommandId=command_id, InstanceId=request.writer.instance_id, PluginName=self.plugin,
            )
            if (invocation["CommandId"], invocation["InstanceId"], invocation["DocumentName"],
                    invocation["DocumentVersion"], invocation["Comment"], invocation["Status"],
                    invocation["ResponseCode"]) != (command_id, request.writer.instance_id, self.document,
                                                    self.version, self.comment(intent), "Success", 0):
                return None
            start = instant(invocation["ExecutionStartDateTime"])
            end = instant(invocation["ExecutionEndDateTime"])
            output = invocation["StandardOutputContent"]
            if not (request.assessed_at - 1 <= start <= end <= self.clock() + 5) or len(output) > 1024:
                return None
            result = json.loads(output)
            if not self.receipt_matches(result, request):
                return None
            if result["reason"] in self.reasons.get(result["status"], ()):
                return CommandReceipt(command_id, result["status"], result["reason"], invocation["ExecutionEndDateTime"])
        except Exception:
            # Eventual visibility, transport errors and malformed receipts all leave the intent pending.
            return None
        return None


class AwsInstancePort(AwsServicePort):
    plugin = "rebootSqlGuest"
    schema = "sql-host-reboot.v1"
    comment_prefix = "sql-guest-reboot:"
    reasons = {"blocked": REASONS["blocked"] | {"boot-changed"}}

    def __init__(self, ssm, lambda_client, observer, document, version, clock, host_document, host_version, wait=time.sleep):
        super().__init__(ssm, lambda_client, observer, document, version, clock)
        self.host_document, self.host_version, self.wait = host_document, host_version, wait

    def dispatch(self, request, intent):
        return super().dispatch(request, intent, {"BootId": [request.boot_id]})

    def receipt_matches(self, result, request):
        return super().receipt_matches(result, request) and result["bootId"] == request.boot_id

    def observe_host(self, request):
        observation = self.read_host(request.writer, "sql-instance-read:" + request.incident_id)
        if observation is None:
            return None
        safe = observation["backup"] == "idle" and observation["serviceJobIdle"] is True
        return Host(observation["bootId"], observation["sqlService"], safe)

    def read_host(self, writer, comment, *, certificate=False):
        sent_at = self.clock()
        try:
            parameters = {"Parameters": {"IncludeCertificate": ["true"]}} if certificate else {}
            response = self.ssm.send_command(
                DocumentName=self.host_document, DocumentVersion=self.host_version, InstanceIds=[writer.instance_id],
                Comment=comment, TimeoutSeconds=30, MaxConcurrency="1", MaxErrors="0", **parameters,
            )
            command = response["Command"]["CommandId"]
            if not valid_command_id(command):
                return None
        except Exception:
            return None
        for delay in ((2, 4, 6) if certificate else (1, 2, 3)):
            self.wait(delay)
            try:
                invocation = self.ssm.get_command_invocation(
                    CommandId=command, InstanceId=writer.instance_id, PluginName="observeSqlHost")
                status = invocation["Status"]
                if status in {"Pending", "InProgress", "Delayed"}:
                    continue
                if (invocation["CommandId"], invocation["InstanceId"], invocation["DocumentName"],
                        invocation["DocumentVersion"], invocation["Comment"], status, invocation["ResponseCode"]) != (
                        command, writer.instance_id, self.host_document, self.host_version, comment, "Success", 0):
                    return None
                start, end = (instant(invocation[key]) for key in ("ExecutionStartDateTime", "ExecutionEndDateTime"))
                output = invocation["StandardOutputContent"]
                if not sent_at - 5 <= start <= end <= self.clock() + 5 or len(output) > 2048:
                    return None
                result = json.loads(output)
                if (result["schema"] != "sql-host-observation.v2" or not valid_command_id(result.get("bootId")) or
                        not {"backup", "serviceJobIdle", "sqlService"} <= result.keys() or
                        result["storage"] != {"instanceId": writer.instance_id, "provisioningId": writer.provisioning_id,
                                              "dataVolumeId": writer.data_volume_id}):
                    return None
                return result
            except Exception:
                # Invocation visibility can lag SendCommand. Observe within this fixed budget.
                continue
        return None


def handler(event, context):
    # Reconciliation remains callable if intake is disabled. It never dispatches a command.
    import boto3
    from botocore.config import Config

    if isinstance(event, dict) and event.get("operation") in ("reviewSqlCoordinator", "checkWriterTls", "checkSqlBackups"):
        from .monitor_gateway import run_monitor

        config = Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=3)
        try:
            result = run_monitor(event, boto3.Session(), config)
        except Exception:
            # AWS exception payloads can contain command arguments. Surface only a fixed failure.
            raise RuntimeError("SQL coordinator monitoring readback unavailable") from None
        log = {key: result[key] for key in ("status", "code", "writerGeneration") if key in result}
        if notice := result.get("notice"):
            log.update(code=notice["code"], correlation=notice["correlation"], noticeKey=notice["noticeKey"])
        print(json.dumps(log))
        return result

    try:
        operation = event["operation"]
        if operation == "runSqlLifecycle":
            from .lifecycle_gateway import run_lifecycle

            config = Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=4)
            result = run_lifecycle(event, boto3.Session(), config)
            print(json.dumps({key: result[key] for key in ("schema", "requestId", "status", "code") if key in result}))
            return result
        replacement = operation in {"openReplacement", "runReplacement", "recordSqlRetention", "runPromotion"}
        if operation not in {"startSqlService", "reconcileSqlService", "waitForNativeEc2",
                             "rebootSqlGuest", "reconcileSqlGuest"} and not replacement:
            raise ValueError("Unknown operation")
        request = None if operation == "recordSqlRetention" else read_request(
            event, os.environ["SQL_RECOVERY_ACCOUNT"], os.environ["AWS_REGION"],
            os.environ["SQL_RECOVERY_EXECUTION_PREFIX"], int(os.environ["SQL_RECOVERY_INCIDENT_SECONDS"]),
            time.time(), replacement=replacement)
    except (KeyError, TypeError, ValueError):
        return {"schema": "sql-service-recovery.v1", "status": "rejected", "reason": "recovery-input-unverified"}

    # SendCommand has no idempotency token. A lost response is read back by comment instead of sending again.
    config = Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=4)
    observer_config = Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=21)
    store = DynamoDbWriterStore(boto3.client("dynamodb", config=config), os.environ["SQL_RECOVERY_TABLE_ARN"])
    if replacement:
        if not os.environ.get("SQL_REPLACEMENT_MANIFEST_SHA256"):
            return {"schema": "sql-replacement.v1", "status": "BLOCKED", "code": "REPLACEMENT_NOT_INSTALLED"}
        from .replacement_gateway import run_replacement
        result = run_replacement(event, request, operation, store, boto3.Session(), config)
        print(json.dumps({key: result[key] for key in ("schema", "incidentId", "status", "code", "step") if key in result}))
        return result
    document, version = os.environ["SQL_RECOVERY_DOCUMENT"], os.environ["SQL_RECOVERY_DOCUMENT_VERSION"]
    ssm = boto3.client("ssm", config=config)
    observer = boto3.client("lambda", config=observer_config)
    observer_arn = os.environ["SQL_RECOVERY_OBSERVER_ARN"]
    port = AwsServicePort(ssm, observer, observer_arn, document, version, time.time)
    gateway = ServiceRecovery(store, port, document, version, time.time)
    if request.strategy == "startSqlOnExistingInstance":
        result = run_service(gateway, request, operation)
    else:
        reboot_document = os.environ["SQL_RECOVERY_REBOOT_DOCUMENT"]
        reboot_version = os.environ["SQL_RECOVERY_REBOOT_VERSION"]
        guest = AwsInstancePort(ssm, observer, observer_arn, reboot_document, reboot_version, time.time,
                                os.environ["SQL_RECOVERY_HOST_DOCUMENT"], os.environ["SQL_RECOVERY_HOST_VERSION"])
        instance = InstanceRecovery(store, guest, reboot_document, reboot_version, time.time)
        result = run_instance(instance, gateway, request, operation, event)
    print(json.dumps(result, separators=(",", ":")))
    return result


def run_service(gateway, request, operation):
    if operation == "startSqlService":
        return (gateway.start(request) if os.environ["SQL_RECOVERY_ENABLED"] == "true"
                else gateway.result(request, "blocked", "service-recovery-inhibited"))
    if operation == "reconcileSqlService":
        return gateway.reconcile(request)
    return gateway.result(request, "rejected", "operation-does-not-match-diagnosis")


def run_instance(instance, gateway, request, operation, event):
    if operation in {"startSqlService", "reconcileSqlService"}:
        try:
            continuation = instance.service_continuation(request, event["ec2Recovery"])
        except (KeyError, TypeError, ValueError):
            return gateway.result(request, "rejected", "ec2-continuation-unverified")
        return run_service(gateway, continuation, operation)
    if request.strategy == "waitForNativeEc2Recovery" and operation == "waitForNativeEc2":
        return instance.wait_native(request)
    if request.strategy == "rebootGuest":
        if operation == "rebootSqlGuest":
            return (instance.reboot(request) if os.environ["SQL_RECOVERY_REBOOT_ENABLED"] == "true"
                    else instance.result(request, "blocked", "guest-reboot-inhibited"))
        if operation == "reconcileSqlGuest":
            return instance.reconcile(request)
    return instance.result(request, "rejected", "operation-does-not-match-diagnosis")
