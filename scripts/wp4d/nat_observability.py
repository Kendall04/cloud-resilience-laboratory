"""Best-effort JSON observations of the existing DEV NAT execution."""
from datetime import datetime, timezone
from functools import wraps
import json
import re
import time


UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
TIMESTAMP = (r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
             r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})")
BOOTSTRAP = r"(?m)^E13_NAT_BOOTSTRAP_V1 i-[0-9a-f]{8,17} ([0-9]{1,12}) CONFIGURED\r?$"
MUTATIONS = {
    "associate_address": "AssociateAddress",
    "create_route": "CreateRoute",
    "replace_route": "ReplaceRoute",
    "modify_instance_attribute": "ModifyInstanceAttribute",
}
ERROR_CODES = {
    "AccessDenied", "UnauthorizedOperation", "RequestLimitExceeded",
    "InvalidAllocationID.NotFound", "InvalidNetworkInterfaceID.NotFound",
    "InvalidRouteTableID.NotFound", "InvalidInstanceID.NotFound",
}


def best_effort(function):
    @wraps(function)
    def observe(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except Exception:
            return None
    return observe


@best_effort
def observe_start():
    return time.monotonic_ns()


def matching(value, pattern):
    if type(value) is str and len(value) <= 128 and re.fullmatch(pattern, value):
        return value
    return None


def utc(value):
    if matching(value, TIMESTAMP) is not None:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
                timezone.utc).isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError):
            pass
    return None


def object_fields(value):
    return value if type(value) is dict else {}


class Trace:
    def __init__(self, event, config, context, received_ms, started_ns):
        self.identity = {
            "environment": config["environment"],
            "region": config["region"],
            "action": config["binding"].rsplit("/", 1)[1],
            "lambda_request_id": matching(getattr(context, "aws_request_id", None), UUID),
            "lambda_version": matching(getattr(context, "function_version", None), r"[0-9]{1,12}"),
        }
        self.started_ns = started_ns
        self.sequence = 0
        self.journal_status = None
        self.operation_mode = None
        self.effect_reported = False
        self.member_reported = False
        self.bootstrap_at_ms = None
        self.network_verified = None
        self.provenance(event, received_ms)

    @best_effort
    def provenance(self, event, received_ms):
        event = object_fields(event)
        detail = object_fields(event.get("detail"))
        self.identity.update(event_id=matching(event.get("id"), UUID))
        self.record(
            "event_received", observed_at_ms=received_ms, event_time=utc(event.get("time")),
            activity_id=matching(detail.get("ActivityId"), UUID),
            activity_started_at=utc(detail.get("StartTime")),
            activity_ended_at=utc(detail.get("EndTime")),
        )

    @best_effort
    def record(self, milestone, observed_at_ms=None, started_ns=None, **fields):
        observed_at_ms = time.time_ns() // 1_000_000 if observed_at_ms is None else observed_at_ms
        if started_ns is not None:
            fields["duration_ms"] = (time.monotonic_ns() - started_ns) // 1_000_000
        self.sequence += 1
        row = {"event": milestone, "observed_at_ms": observed_at_ms, "sequence": self.sequence,
               **self.identity, **fields}
        print(json.dumps({key: value for key, value in row.items() if value is not None},
                         separators=(",", ":")), flush=True)

    @best_effort
    def operation(self, operation):
        self.identity["operation_id"] = matching(operation, UUID)

    @best_effort
    def event_identity(self, identity):
        self.identity.update(asg=identity[0], instance_id=identity[1])
        self.record("event_identity_validated")

    @best_effort
    def membership(self, state):
        if not self.member_reported:
            member = state["membership"]
            self.identity.update(availability_zone=member["az"], eni_id=member["eni"])
            self.member_reported = True
            self.record("membership_verified")

    @best_effort
    def admission(self, prepared):
        self.operation_mode = "new" if prepared else "resumed"
        self.record("operation_admitted", operation_mode=self.operation_mode)

    @best_effort
    def effect(self, value, source, started_ns=None):
        state = value["state"]
        if state == "UNKNOWN" and source == "aws_readback":
            source = None
        milestone = "effect_unconfirmed"
        if state == "APPLIED":
            milestone = "effect_reconciled" if self.operation_mode == "resumed" else "effect_observed"
        self.record(milestone, state=state, evidence_source=source,
                    operation_mode=self.operation_mode, started_ns=started_ns)
        self.effect_reported = True

    @best_effort
    def response(self, name, result, started_ns):
        result = object_fields(result)
        metadata = object_fields(result.get("ResponseMetadata"))
        http_status = metadata.get("HTTPStatusCode")
        accepted = type(http_status) is int and 200 <= http_status < 300
        outcome = "accepted" if accepted else "returned"
        if result.get("Return") is False:
            outcome = "reported_failure"
        self.record("aws_response", api=name, status=outcome, started_ns=started_ns,
                    aws_request_id=matching(metadata.get("RequestId"), UUID))

    @best_effort
    def response_error(self, name, error, started_ns):
        response = object_fields(getattr(error, "response", None))
        error_code = object_fields(response.get("Error")).get("Code")
        metadata = object_fields(response.get("ResponseMetadata"))
        self.record("aws_response", api=name, status="not_confirmed", started_ns=started_ns,
                    aws_request_id=matching(metadata.get("RequestId"), UUID),
                    error_code=error_code if type(error_code) is str and error_code in ERROR_CODES else None)

    @best_effort
    def console(self, response):
        # Publish only after verify accepts the instance, marker and deadline.
        self.bootstrap_at_ms = None
        output = object_fields(response).get("Output")
        if type(output) is str and len(output) <= 200000:
            match = re.search(BOOTSTRAP, output)
            if match:
                self.bootstrap_at_ms = int(match[1]) * 1000

    @best_effort
    def readiness(self, verified, started_ns):
        self.network_verified = verified
        if verified:
            self.record("bootstrap_verified", bootstrap_at_ms=self.bootstrap_at_ms)
        self.record("network_verification", status="verified" if verified else "unverified",
                    started_ns=started_ns, private_https="unverified")

    @best_effort
    def journal_outcome(self, result):
        self.journal_status = result["status"]

    @best_effort
    def finish(self, success):
        status = "success" if success else "failure"
        if not success and self.journal_status == "UNCERTAIN":
            status = "uncertain"
        self.record("invocation_finished", status=status, journal_status=self.journal_status,
                    operation_mode=self.operation_mode, network_verified=self.network_verified,
                    private_https="unverified", started_ns=self.started_ns)

    def instrument(self, clients):
        # These modules are loaded from the protected package for this invocation.
        # The unchanged bootstrap discards them after each invocation.
        from scripts.nat import reliability
        from scripts.recovery import nat
        from scripts.wp4d import aws_runtime

        launch_event = reliability.launch_event
        verify = reliability.verify
        trace = self

        def observe_launch(event, config):
            identity = launch_event(event, config)
            trace.event_identity(identity)
            return identity

        def observe_readiness(*args, **kwargs):
            started = observe_start()
            try:
                evidence = verify(*args, **kwargs)
            except Exception:
                trace.readiness(False, started)
                raise
            trace.readiness(True, started)
            return evidence

        class ObservedTransport(aws_runtime.Nat):
            def context(self, *args, **kwargs):
                state = super().context(*args, **kwargs)
                trace.membership(state)
                return state

            def effect(self, *args, **kwargs):
                started = observe_start()
                value = super().effect(*args, **kwargs)
                trace.effect(value, "aws_readback", started)
                return value

        class ObservedJournal(nat.Journal):
            def accept(self, operation, request, prepare):
                prepared = False

                def observe_prepare():
                    nonlocal prepared
                    prepared = True
                    return prepare()

                intent = super().accept(operation, request, observe_prepare)
                trace.admission(prepared)
                return intent

            def effect(self, *args, **kwargs):
                value = super().effect(*args, **kwargs)
                if value is not None and not trace.effect_reported:
                    trace.effect(value, "retained_journal")
                return value

            def run(self, *args, **kwargs):
                result = super().run(*args, **kwargs)
                trace.journal_outcome(result)
                return result

        observed_ec2 = ObservedEc2(clients["ec2"], trace)
        reliability.launch_event = observe_launch
        reliability.verify = observe_readiness
        nat.Journal = ObservedJournal
        aws_runtime.Nat = ObservedTransport
        return {**clients, "ec2": observed_ec2}


class ObservedEc2:
    def __init__(self, client, trace):
        self.client = client
        self.trace = trace

    def get_console_output(self, **request):
        response = self.client.get_console_output(**request)
        self.trace.console(response)
        return response

    def __getattr__(self, method):
        call = getattr(self.client, method)
        name = MUTATIONS.get(method)
        if name is None:
            return call

        def observe_mutation(**request):
            started = observe_start()
            self.trace.record("aws_request", api=name)
            try:
                response = call(**request)
            except Exception as error:
                self.trace.response_error(name, error, started)
                raise
            self.trace.response(name, response, started)
            return response

        return observe_mutation
