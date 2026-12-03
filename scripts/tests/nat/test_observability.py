"""Run the real packaged DEV entry point with offline AWS and Lambda doubles."""
import copy
from contextlib import redirect_stdout
from datetime import datetime, timezone
import importlib.util
import io
import json
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import wp4d
from test_nat import AWS, DOC, ROOT, S3, UUID, bootstrap


ACTIONS = ("assign_eip", "change_rt", "disable_sdc")
STAMP = 1795795200
ACTIVITY = "22222222-2222-4222-8222-222222222222"
AWS_REQUEST = "33333333-3333-4333-8333-333333333333"
MUTATIONS = {"associate_address", "create_route", "replace_route", "modify_instance_attribute"}


class Store(S3):
    def __init__(self):
        super().__init__()
        self.calls = []

    def get_object(self, Bucket, Key, VersionId=None):
        self.calls.append(("get_object", Bucket, Key, VersionId))
        if VersionId is not None:
            return {"VersionId": VersionId, "Body": io.BytesIO(self.bundle)}
        return super().get_object(Bucket, Key)

    def put_object(self, Bucket, Key, Body, **kwargs):
        self.calls.append(("put_object", Bucket, Key, Body, kwargs))
        return super().put_object(Bucket, Key, Body, **kwargs)


class Clients:
    def __init__(self):
        self.aws = AWS()
        self.aws.stamp = STAMP
        self.aws.event["time"] = datetime.fromtimestamp(STAMP, timezone.utc).isoformat()
        self.calls = []
        self.ambiguous = False

    def __getattr__(self, name):
        method = getattr(self.aws, name)

        def call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            result = method(*args, **kwargs)
            if name in MUTATIONS:
                if self.ambiguous:
                    # The mutation reached EC2 but the SDK lost its response.
                    raise TimeoutError("SENSITIVE_PROVIDER_MESSAGE")
                return {"ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": AWS_REQUEST},
                        "PrivatePayload": "SENSITIVE_PROVIDER_RESPONSE"}
            return result

        return call


class Installed:
    def __init__(self):
        self.clients = Clients()
        self.store = Store()
        self.context = 0

    def invoke(self, action, event=None, observed=True, logging_fails=False):
        event = self.clients.aws.event if event is None else event
        config = self.clients.aws.config
        binding = "nat-recovery/nat-dev/" + action
        config["binding"] = binding
        self.store.bundle = wp4d.artifact(ROOT, DOC["control_bundles"], binding)
        sha = wp4d.digest(self.store.bundle)
        self.assert_package(sha, binding)
        config["bundle"] = {"binding": binding, "bucket": "synthetic-package",
                            "key": "bundles/sha256/" + sha + ".json", "version_id": "approved-version",
                            "sha256": sha}
        self.context += 1
        context = SimpleNamespace(aws_request_id=f"44444444-4444-4444-8444-{self.context:012d}",
                                  function_version="7")
        actual_clients = dict.fromkeys(("ec2", "autoscaling", "iam"), self.clients)
        actual_clients["s3"] = self.store
        output = io.StringIO()
        with patch.dict(sys.modules), patch.object(time, "time", return_value=STAMP):
            runtime = bootstrap()
            sys.modules["runtime"] = runtime
            with patch.object(runtime, "configuration", return_value=config), \
                 patch.object(runtime, "_clients", return_value=actual_clients), redirect_stdout(output):
                if observed:
                    entry_path = ROOT / "scripts/wp4d/nat_entrypoint.py"
                    spec = importlib.util.spec_from_file_location("test_nat_entrypoint", entry_path)
                    entry = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(entry)
                    handler = entry.handler
                else:
                    handler = runtime.handler
                try:
                    if logging_fails:
                        with patch("builtins.print", side_effect=OSError("unavailable stdout")):
                            result = handler(event, context)
                    else:
                        result = handler(event, context)
                except RuntimeError as error:
                    result = str(error)
        return result, [json.loads(line) for line in output.getvalue().splitlines()]

    @staticmethod
    def assert_package(sha, binding):
        if sha != DOC["wp4d"]["selected"][binding]["package_sha256"]:
            raise AssertionError("the fixture must execute the current protected artifact")


class Observability(unittest.TestCase):
    def test_correlates_three_functions_and_duplicate_invocations(self):
        installed = Installed()
        event = installed.clients.aws.event
        event["detail"].update(ActivityId=ACTIVITY, StartTime="2026-11-27T09:59:20-06:00",
                               EndTime="2026-11-27T16:00:00Z", Cause="SENSITIVE_EVENT_TEXT")
        by_action = {}
        for action in ACTIONS:
            result, rows = installed.invoke(action)
            self.assertEqual(result["status"], "SUCCESS")
            self.assertEqual(rows[0]["event"], "event_received")
            self.assertEqual(rows[0]["activity_id"], ACTIVITY)
            self.assertEqual(rows[0]["activity_started_at"], "2026-11-27T15:59:20Z")
            self.assertEqual(rows[0]["activity_ended_at"], "2026-11-27T16:00:00Z")
            self.assertEqual(rows[-1]["event"], "invocation_finished")
            self.assertTrue(all(row["event_id"] == UUID for row in rows))
            self.assertEqual({row["operation_id"] for row in rows[1:]}, {result["operation"]})
            self.assertEqual(len({row["lambda_request_id"] for row in rows}), 1)
            self.assertEqual({row["lambda_version"] for row in rows}, {"7"})
            self.assertEqual({row["action"] for row in rows}, {action})
            self.assertEqual([row["observed_at_ms"] for row in rows],
                             sorted(row["observed_at_ms"] for row in rows))
            self.assertTrue(all(row.get("duration_ms", 0) >= 0 for row in rows))
            self.assertEqual([row["sequence"] for row in rows], list(range(1, len(rows) + 1)))
            names = [r["event"] for r in rows]
            milestones = ("event_identity_validated", "membership_verified", "operation_admitted", "aws_request",
                          "aws_response", "effect_observed", "invocation_finished")
            self.assertEqual([name for name in names if name in milestones], list(milestones))
            response = next(row for row in rows if row["event"] == "aws_response")
            self.assertEqual(response["status"], "accepted")
            self.assertEqual(response["aws_request_id"], AWS_REQUEST)
            effect = next(row for row in rows if row["event"] == "effect_observed")
            self.assertEqual((effect["state"], effect["evidence_source"]), ("APPLIED", "aws_readback"))
            self.assertNotIn("SENSITIVE", json.dumps(rows))
            if action == "disable_sdc":
                marker = next(row for row in rows if row["event"] == "bootstrap_verified")
                self.assertEqual(marker["bootstrap_at_ms"], STAMP * 1000)
                network = next(row for row in rows if row["event"] == "network_verification")
                self.assertEqual((network["status"], network["private_https"]), ("verified", "unverified"))
            else:
                self.assertNotIn("network_verification", names)
            by_action[action] = result["operation"]

            repeated, retry_rows = installed.invoke(action, copy.deepcopy(event))
            self.assertEqual(result, repeated)
            self.assertNotEqual(rows[0]["lambda_request_id"], retry_rows[0]["lambda_request_id"])
            self.assertEqual(retry_rows[-1]["operation_mode"], "resumed")
            self.assertEqual(retry_rows[-1]["operation_id"], result["operation"])
            self.assertEqual(next(r["evidence_source"] for r in retry_rows if r["event"] == "effect_reconciled"),
                             "retained_journal")
            self.assertFalse(any(row["event"] in ("aws_request", "aws_response") for row in retry_rows))
        self.assertEqual(len(set(by_action.values())), 3)
        self.assertEqual([action for action, _ in installed.clients.aws.calls], list(ACTIONS))

    def test_same_calls_waits_results_and_exact_journal_with_or_without_logs(self):
        baseline, observed, broken = (Installed() for _ in range(3))
        for action in ACTIONS:
            for _ in range(2):
                reference, _ = baseline.invoke(action, observed=False)
                actual, _ = observed.invoke(action)
                unavailable_logs, rows = broken.invoke(action, logging_fails=True)
                self.assertEqual(actual, reference)
                self.assertEqual(unavailable_logs, reference)
                self.assertEqual(rows, [])
        for trial in (observed, broken):
            self.assertEqual(trial.clients.calls, baseline.clients.calls)
            self.assertEqual(trial.store.calls, baseline.store.calls)
            self.assertEqual(trial.store.values, baseline.store.values)

    def test_logging_setup_failure_uses_the_original_execution(self):
        baseline, installed = Installed(), Installed()
        original_import = __import__

        def import_without_logging(name, *args, **kwargs):
            if name == "scripts.wp4d.nat_observability":
                raise ImportError("logging module unavailable")
            return original_import(name, *args, **kwargs)

        reference, _ = baseline.invoke("assign_eip", observed=False)
        with patch("builtins.__import__", side_effect=import_without_logging):
            result, rows = installed.invoke("assign_eip")
        self.assertEqual(result, reference)
        self.assertEqual(rows, [])
        self.assertEqual(installed.clients.calls, baseline.clients.calls)
        self.assertEqual(installed.store.calls, baseline.store.calls)
        self.assertEqual(installed.store.values, baseline.store.values)

    def test_existing_route_preserves_replace_verb(self):
        baseline, installed = Installed(), Installed()
        for trial in (baseline, installed):
            trial.clients.aws.route[0] = "eni-00000009"
        reference, _ = baseline.invoke("change_rt", observed=False)
        result, rows = installed.invoke("change_rt")
        self.assertEqual(result, reference)
        self.assertEqual([row["api"] for row in rows if row["event"] == "aws_request"], ["ReplaceRoute"])
        self.assertEqual(installed.clients.calls, baseline.clients.calls)
        self.assertEqual(installed.store.values, baseline.store.values)

    def test_missing_or_invalid_autoscaling_fields_are_optional(self):
        for extras in ({}, {"ActivityId": {"password": "SENSITIVE"}, "StartTime": "SENSITIVE",
                            "EndTime": "2026-35-12T15:24:00Z"},
                       {"ActivityId": "SENSITIVE", "StartTime": "2026-11-27T16:00:00",
                        "EndTime": ["SENSITIVE"]}):
            with self.subTest(extras=extras):
                installed = Installed()
                event = installed.clients.aws.event
                event["detail"].update(extras)
                result, rows = installed.invoke("assign_eip")
                self.assertEqual(result["status"], "SUCCESS")
                self.assertFalse({"activity_id", "activity_started_at", "activity_ended_at"} & set(rows[0]))
                self.assertNotIn("SENSITIVE", json.dumps(rows))

    def test_uncertain_operation_does_not_redispatch_after_a_lost_response(self):
        baseline, installed = Installed(), Installed()
        for trial in (baseline, installed):
            trial.clients.ambiguous = True
        for retry in (False, True):
            reference, _ = baseline.invoke("assign_eip", observed=False)
            result, rows = installed.invoke("assign_eip")
            self.assertEqual(result, reference)
            self.assertEqual(result, "E1_WP4D_CONTROL_FAILED")
            self.assertEqual(rows[-1]["status"], "uncertain")
            self.assertEqual(rows[-1]["operation_mode"], "resumed" if retry else "new")
            unresolved = next(row for row in rows if row["event"] == "effect_unconfirmed")
            self.assertEqual(unresolved["state"], "UNKNOWN")
            self.assertNotIn("evidence_source", unresolved)
            self.assertFalse(any(row["event"] == "effect_observed" for row in rows))
            self.assertEqual(sum(row["event"] == "aws_request" for row in rows), 0 if retry else 1)
            self.assertNotIn("SENSITIVE", json.dumps(rows))
        self.assertEqual(len(installed.clients.aws.calls), 1)
        self.assertEqual(installed.clients.calls, baseline.clients.calls)
        self.assertEqual(installed.store.calls, baseline.store.calls)
        self.assertEqual(installed.store.values, baseline.store.values)

    def test_identity_rejection_never_logs_untrusted_values_or_mutates(self):
        installed = Installed()
        event = installed.clients.aws.event
        event["detail"]["AutoScalingGroupName"] = "SENSITIVE"
        result, rows = installed.invoke("assign_eip")
        self.assertEqual(result, "E1_WP4D_CONTROL_FAILED")
        self.assertEqual([row["event"] for row in rows], ["event_received", "invocation_finished"])
        self.assertEqual(rows[-1]["status"], "failure")
        self.assertNotIn("SENSITIVE", json.dumps(rows))
        self.assertEqual(installed.clients.calls, [])

    def test_readiness_failure_preserves_calls_waits_and_evidence(self):
        baseline, installed = Installed(), Installed()
        observations = []
        for trial, observed in ((baseline, False), (installed, True)):
            trial.clients.aws.ready()
            trial.clients.aws.console = "missing"
            with patch.object(time, "sleep") as sleep:
                result, rows = trial.invoke("disable_sdc", observed=observed)
            self.assertEqual(result, "E1_WP4D_CONTROL_FAILED")
            observations.append(sleep.call_args_list)
        self.assertEqual(observations[0], observations[1])
        self.assertEqual(len(observations[1]), 11)
        self.assertEqual(installed.clients.calls, baseline.clients.calls)
        self.assertEqual(installed.store.calls, baseline.store.calls)
        self.assertEqual(installed.store.values, baseline.store.values)
        self.assertFalse(any(row["event"] == "bootstrap_verified" for row in rows))
        verification = next(row for row in rows if row["event"] == "network_verification")
        self.assertEqual((verification["status"], verification["private_https"]), ("unverified", "unverified"))
        self.assertEqual(rows[-1]["status"], "failure")

    def test_entrypoint_and_logger_are_only_packaged_for_dev_nat(self):
        for binding in wp4d.RESERVED:
            files = wp4d.package_sources(binding)
            expected = binding.startswith("nat-recovery/nat-dev/")
            self.assertEqual("scripts/wp4d/nat_observability.py" in files, expected)
            self.assertEqual("scripts/wp4d/nat_entrypoint.py" in files, expected)
        dockerfile = (ROOT / "scripts/wp4d/Nat.Controller.Dockerfile").read_text()
        self.assertIn('CMD ["nat_entrypoint.handler"]', dockerfile)
        self.assertIn("COPY scripts/wp4d/nat_entrypoint.py /var/task/nat_entrypoint.py", dockerfile)
