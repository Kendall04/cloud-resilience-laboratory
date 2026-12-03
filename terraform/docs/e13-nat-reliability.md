# NAT instance recovery runbook

The [recovery guide](../../docs/recovery.md#automatic-nat-recovery) explains the per-zone replacement mechanism. This runbook covers installation, failure diagnosis, and the evidence an operator needs before declaring egress restored.

## Current DEV installation and version transition

Keep `dev_nat_inhibited=true` and `dev_delivery_inhibited=true` during installation. NAT inhibition stops the three handlers and the launch rule. The delivery gateway and cleanup use an independent hold. Releasing NAT must leave those application writers inhibited.

Prepare protected launch bindings for the exact environment, VPC, subnet, Availability Zone, instance profile, security group, launch-template ID and numeric version, EIP, and route table. Read back the three published numeric Lambda versions, exact bundle versions, rule targets, qualified permissions, retry and destination settings, and role bindings. A qualifier change replaces its invoke permissions and async configuration. Reconcile accepted old-version work before removing those bindings. Inhibition alone does not cancel queued work. Preserve failure queues and avoid mutable aliases or unqualified admission.

Review the inhibited security installation first, then the separate Global NAT plan. A separately authorized activation changes only the approved inhibition values before the reviewed ASG launch. For a stopped or uncertain installation, keep the holds in place and use current owner state and exact package identities to review a correction. An old version bound to a different network cannot serve as rollback. See [native lifecycle](native-dev-lifecycle.md).

## Event handling and failure triage

The [controller configuration](../infra/security/modules/controller_compute/main.tf.json) accepts successful EC2 launches from the exact account, region, and approved Auto Scaling groups. It invokes independently scoped versions of the EIP, route, and source/destination-check handlers. The event instance must match the independently resolved current group member. Each duty derives a stable operation identity from the event.

| Failure boundary | Policy |
| --- | --- |
| EventBridge delivery | At most three retries and 900 seconds of event age. Undeliverable events go to the delivery failure queue. |
| Accepted Lambda invocation | At most one function-error retry and 900 seconds of async event age. Failed executions go to a separate destination. |
| Failed failure-destination delivery | Use CloudWatch signals to investigate. A metric alone cannot establish that the payload was retained. |

The queues are environment-scoped, encrypted, and retain messages for 14 days. They have no automatic consumer or redrive. Correlate the event, numeric handler version, operation ID, and action journal. An unresolved attempt can have taken effect. Read the actual membership and mutation result before considering any retry. Keep raw console output, credentials, and private payloads out of shared evidence.

## CloudWatch recovery investigation

In CloudWatch **Logs Insights**, select **Logs Insights QL**, the DEV account and
region, and these three log groups together:

- `/aws/lambda/e1-nat-recovery-nat-dev-assign-eip`
- `/aws/lambda/e1-nat-recovery-nat-dev-change-rt`
- `/aws/lambda/e1-nat-recovery-nat-dev-disable-sdc`

Start with a 30-minute window around the incident and widen it if needed. The
groups retain 14 days. Use the operator's existing log-query access. Each
Lambda execution role writes to its own group. The instrumented versions emit
one JSON object per milestone on stdout. Logs Insights discovers those fields
in Standard log groups. Historical versions may only have Lambda platform
records. [Discovered fields](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_AnalyzeLogData-discoverable-fields.html)

### Recovery timeline

Replace `EVENT_ID` with the EventBridge ID. If you only know an AZ, ASG, or
instance ID, use the NAT history query to find that ID first. Keep the three
IDs visible. `event_id` identifies the launch event across functions,
`operation_id` identifies a duty across repeats, and `lambda_request_id`
identifies one invocation.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, @timestamp, @log,
       action, event, sequence, event_id, operation_id, lambda_request_id,
       lambda_version, asg, availability_zone, instance_id, eni_id,
       api, status, state, evidence_source, operation_mode, journal_status,
       bootstrap_at_ms, network_verified, private_https
| filter event_id = "EVENT_ID"
| sort observed_at_ms asc
| limit 300
```

`observed_at_ms` orders the wall-clock observations across functions. Equal
times and clock skew limit the ordering of independent Lambdas. For the exact
order within an invocation, copy its `lambda_request_id` into the next query.
`sequence` is authoritative within that invocation, including ties and clock
adjustments. CloudWatch `@timestamp` identifies the log event time, and
`@ingestionTime` can help investigate delivery lag.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, @timestamp, @ingestionTime,
       @log, event, sequence, event_id, operation_id, lambda_request_id,
       api, aws_request_id, status, state, evidence_source, duration_ms, bootstrap_at_ms
| filter lambda_request_id = "LAMBDA_REQUEST_ID"
| sort sequence asc
| limit 100
```

### NAT history

Use the AZ filter as shown or replace it with `asg = "ASG_NAME"` or
`instance_id = "INSTANCE_ID"`. The ASG and instance are emitted after event
identity validation. The AZ is available after membership resolution. Use the
event timeline for earlier records, including `event_received`.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, event_id, action, event,
       availability_zone, asg, instance_id, lambda_request_id, sequence, status
| filter availability_zone = "us-east-1a"
| sort observed_at_ms desc
| limit 200
```

### Measured durations

`aws_response` measures the local SDK call, the effect rows with a duration
measure the runtime effect check, `network_verification` measures joint
readiness verification, and `invocation_finished` measures the instrumented
invocation. Durations use the local monotonic clock. A retained effect can
appear without a fresh duration. Durations can overlap or be nested. Keep
them per invocation and avoid summing them across functions. For the bootstrap
marker time, inspect `bootstrap_at_ms` on `bootstrap_verified` in the
timeline or the exact invocation.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, action, event, api,
       duration_ms, status, state, evidence_source, operation_id, lambda_request_id
| filter event_id = "EVENT_ID" and ispresent(duration_ms)
| sort observed_at_ms asc
| limit 100
```

### New operations, repeats, and reconciliation

A `new` admission prepared an intent. A `resumed` admission reused one.
Compare the request IDs for a shared operation ID to see separate invocations.
An `effect_reconciled` row shows confirmed evidence from the retained journal
or from a fresh AWS readback, as indicated by `evidence_source`. Open the full
timeline before attributing a repeat to Lambda, EventBridge, or manual
delivery.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, action, event, sequence,
       operation_id, lambda_request_id, operation_mode, state, evidence_source,
       status, journal_status
| filter event_id = "EVENT_ID"
| filter event in ["operation_admitted", "effect_observed", "effect_reconciled",
                   "effect_unconfirmed", "invocation_finished"]
| sort observed_at_ms asc
| limit 150
```

### Errors and incomplete traces

Use the first query for explicit failure signals. `not_confirmed` and
`UNKNOWN` leave the EC2 effect unresolved. A function failure can follow a
successful write. Inspect the journal and live readback through the approved
operator procedure before considering another attempt.

```logs-insights
fields fromMillis(observed_at_ms) as observed_utc, @log, action, event,
       operation_id, lambda_request_id, api, aws_request_id, error_code,
       status, state, journal_status, network_verified
| filter event_id = "EVENT_ID"
| filter (event = "aws_response" and status in ["not_confirmed", "reported_failure"])
      or event = "effect_unconfirmed"
      or (event = "network_verification" and status = "unverified")
      or (event = "invocation_finished" and status in ["failure", "uncertain"])
| sort observed_at_ms asc
| limit 100
```

Use the next query to find structured invocations with only one of the
receipt and finish markers. An empty result only covers invocations with a
visible marker. If a duty has no trace, widen the time window and check its
version, Lambda platform logs and the separate EventBridge delivery and
Lambda execution failure queues. Allow for delayed ingestion and best-effort
application logging before assigning a result.

```logs-insights
filter event_id = "EVENT_ID" and ispresent(lambda_request_id)
| filter event in ["event_received", "invocation_finished"]
| stats count_distinct(event) as markers, max(observed_at_ms) as last_observed_ms
  by action, lambda_request_id
| filter markers < 2
| sort last_observed_ms desc
| limit 100
```

### Auto Scaling launch times

The native activity fields are optional and appear on `event_received`. The
same source timestamps may appear on each invocation. Use `activity_id` to
recognize the same launch activity. When both timestamps parse, `launch_ms`
measures the reported Auto Scaling activity interval. This interval does not
measure loss of egress or time spent detecting the unhealthy member.
[Logs Insights date functions](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html)

```logs-insights
filter event_id = "EVENT_ID" and event = "event_received"
| filter ispresent(activity_id) or ispresent(activity_started_at) or ispresent(activity_ended_at)
| fields parseDate(activity_started_at, "yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]X") as launch_start_ms,
         parseDate(activity_ended_at, "yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]X") as launch_end_ms
| fields launch_end_ms - launch_start_ms as launch_ms
| sort observed_at_ms asc
| display event_id, activity_id, action, lambda_request_id, event_time,
          activity_started_at, activity_ended_at, launch_ms
| limit 100
```

### Example diagnosis

In the local fixture, `assign_eip` records `aws_response: accepted` and then
`effect_observed: APPLIED` with `aws_readback`. A later invocation with the
same operation ID records `effect_reconciled` with `retained_journal` and has
no `aws_request`. Separately, `disable_sdc` records `bootstrap_verified`
and `network_verification: verified`. That confirms the bootstrap and network
configuration seen by the handler. `private_https: unverified` remains the
egress verdict.

Local checks cover emitted JSON and query fields. During an authorized
CloudWatch review, confirm the selected groups, field discovery, and the
timeline for a real event before relying on the queries for live diagnosis.
An access error should be checked against existing operator access to the
three groups before requesting an IAM change.

## Forwarding evidence

1. Verify the current instance is healthy and in service, and matches the approved launch and network membership.
2. Read back EIP association, the active private default route to its network interface, and source/destination checking disabled.
3. Check the fixed bootstrap marker for the exact instance after launch. The bootstrap verifies IP forwarding, the NAT rule, the service, and the interface default route before emitting `E13_NAT_BOOTSTRAP_V1`. Missing or malformed evidence fails closed.
4. Observe HTTPS from an approved workload using the exact private subnet route. Bind the observation to the current instance, route, and expected EIP. The result remains `UNVERIFIED_LIVE_PROOF_REQUIRED` until this traffic is observed.

The [readiness checker](../../scripts/nat/reliability.py) runs after the source/destination-check duty and observes the other duties' effects without assuming their order. It performs bounded readbacks. A successful mutation, a boot marker, or an Internet request from the NAT host has a narrower scope than private-subnet egress. Use [results](../../docs/RESULTS.md) for the measured DEV trial.

## Maintainer and administrator boundaries

The administrator selects an exact reviewed AMI and newer numeric launch version. Keep identity, fixed bootstrap, network, profile, security groups, and remaining launch controls within the approved binding. Plan an outage for one zone at a time. Verify the old/candidate hashes and source identity through the separate approval path, and reconcile the launch binding with the Global owner. The recovery handlers cannot patch templates or terminate instances.

The replacement validator checks a scoped approval projection. The repository has no live port or automatic patch executor for that validator. Real rollout requires independent readback, all three action results, and verified private-subnet HTTPS. Confirm failure containment and notification delivery separately before proceeding to the other zone. Only an exact previous configuration qualified on the same network is a rollback candidate.

```sh
python -I -B scripts/tests/nat/run.py
```

The checks are offline. See [validation effects](validation.md) and the [operational guide](bootstrap.md) before reaching AWS.
