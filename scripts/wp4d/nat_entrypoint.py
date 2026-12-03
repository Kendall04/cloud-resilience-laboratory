"""Lambda entry point for the three protected DEV NAT bindings."""
import time

import runtime


BINDINGS = {
    "nat-recovery/nat-dev/assign_eip",
    "nat-recovery/nat-dev/change_rt",
    "nat-recovery/nat-dev/disable_sdc",
}


def handler(event, context):
    trace = None
    try:
        try:
            received_ms = time.time_ns() // 1_000_000
            started_ns = time.monotonic_ns()
        except Exception:
            received_ms = started_ns = None
        config = runtime.configuration()
        runtime.require(config["binding"] in BINDINGS and config["environment"] == "dev")
        clients = runtime._clients(config)
        with runtime._installed(clients["s3"], config):
            try:
                from scripts.wp4d.nat_observability import Trace
                trace = Trace(event, config, context, received_ms, started_ns)
                clients = trace.instrument(clients)
            except Exception:
                # Setup is optional and precedes recovery. Never rerun recovery.
                trace = None
            runtime.require(event.get("source") == "aws.autoscaling")
            operation = runtime._operation_id(event, config, True)
            if trace is not None:
                trace.operation(operation)
            result = runtime._nat(clients, config, operation, event)
    except Exception:
        if trace is not None:
            trace.finish(False)
        raise RuntimeError("E1_WP4D_CONTROL_FAILED") from None
    if trace is not None:
        trace.finish(True)
    return result
