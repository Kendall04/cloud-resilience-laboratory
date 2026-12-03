# Recovery of the existing SQL instance

The Standard coordinator uses EC2 simplified automatic recovery for
infrastructure faults on the eligible DEV `t3a.small` writer. AWS enables it
by default for supported instances. The gateway checks the live
`AutoRecovery=default` setting, EBS root and the lab launch profile. It
observes the same writer while AWS can recover it. The lab needs no additional
CloudWatch recovery action or instance-specific alarm. AWS publishes terminal
success and failure events in Health. A failed system check or initializing
status only permits bounded observation and cannot attest that AWS started
moving the instance. [EC2 simplified recovery](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-configuration-recovery.html) · [Recovery evidence](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-if-automatic-recovery-occurred.html)

| Current evidence | Coordinator action |
| --- | --- |
| System status impaired, running eligible instance | Observe AWS recovery and recheck the exact writer. A hardware or capacity issue can outlast the wait. |
| System status returns healthy | Verify current EBS, host mount, SQL unit and strict SQL connection before closing. |
| Isolated guest impairment confirmed by AWS status and the detector, SQL stopped, host quiescent | A separately enabled operation can request one graceful guest reboot. |
| AWS scheduled stop or reboot, maintenance, backup, restore or pending effect | Protect the operation and escalate or wait within the existing budget. |
| Instance stopped after a recorded user request or a known infrastructure shutdown | Keep the source and report the cause. An unclassified stop requires operator review. |
| Instance terminating or terminated, EBS impaired, suspected AZ impact, ambiguous signals, or connectivity alone | Review the relevant evidence and preserve the writer record. |

## Guest reboot

The gateway checks the diagnosed identity, generation, authority version and
freshness. It conditionally acquires a 420-second lease, rereads EC2 and the
authorized data EBS, and checks SQL through the existing probe. If SQL already
works, it releases the clean lease and closes the incident as transitory. A
reboot needs a fresh SSM observation of the same boot, verified storage, idle
backup and a stopped service. A final EC2 health read excludes current system,
storage, maintenance or AZ impairment before the gateway records the intent.

One acknowledged conditional write permits one SendCommand to the pinned
document. The host independently checks the boot UUID and deadline, uses the
existing bootstrap and backup locks, verifies the authorized mount and
rechecks the stopped service before enqueuing a graceful `systemctl reboot`.
The systemd reboot transaction terminates the guest normally. EC2
`RebootInstances` queues a request asynchronously and can force a reboot
after a guest shutdown timeout. The host document keeps the final exclusion
and the reboot request in the same operation. [systemctl reboot](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) · [EC2 RebootInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RebootInstances.html)

On an uncertain response, the workflow only reads back evidence. It requires
healthy EC2, the same instance, AZ, provisioning ID and both EBS IDs, and
fresh SSM proof of a different boot ID and the approved data mount. A delayed
command for the old boot cannot enqueue work in the new guest. An exact
terminal SSM refusal also permits settlement without a reboot. Inconclusive
evidence leaves the effect pending after lease expiry. The coordinator
preserves the writer generation and records `recoveryIncomplete` when the
readback budget is exhausted.

Once EC2 and storage are verified, a fresh physical SQL query uses the
existing strict certificate and hostname validation. It checks that the
application files use the authorized mount. If SQL is positively stopped
and the host is quiescent, the existing [SQL service path](sql-service-recovery.md)
can start it under a new authority lease when enabled. Failed TLS or SQL
readiness cannot close the incident as recovered.

## Budgets and enablement

Diagnosis keeps its original admission deadline and three attempts. Native
observation adds up to ten 60-second waits and an absolute 12-minute deadline
from assessment. Guest reconciliation adds up to eight 30-second waits.
The workflow has a 30-minute overall timeout. A reboot dispatch expires
at the earlier of the incident deadline and 90 seconds after assessment.
Service-start follow-up uses only the same verified writer and its own
short dispatch deadline.

Security Terraform uses the existing recovery gateway, its ZIP and the
same authority table. Installing the package allows passive observation.
`sql_service_recovery_binding.guest_reboot_enabled` defaults to false,
independent of the SQL service switch. Only explicit enablement grants
SendCommand for the guest reboot document. Qualify the EC2 maintenance
option readback, SSM agent version, Linux boot ID and systemd behavior on the
approved Storage & TLS AMI before enabling it. The strict SQL/TLS and backup
lock prerequisites remain those of service recovery.

The Same-AZ and Cross-AZ branches continue to escalate. The current intent
targets the existing writer. A future candidate launch needs deterministic
provisioning identity before EC2/EBS allocation, a per-effect dispatch permit,
authenticated fencing and separate technical receipts. Keep the existing
writer identity and operation receipt namespaces independent when adding
that integration.
