# Demonstrated results

These results come from scoped DEV trials. Recovery times describe the observed events and do not establish a service-level guarantee.

| Capability | What was observed |
| --- | --- |
| Automatic DEV delivery | A merge triggered CI and a Docker build. The pipeline published an immutable ECR digest, deployed it on ECS, and verified the client response. |
| Blue/green rollback | A separate DEV exercise deployed a different image digest, restored the prior digest, verified SQL/KMS continuity, and observed the inactive tasks and targets drain. |
| Strict SQL TLS | A DEV release used the definitive server CA with hostname verification. The application established new SQL connections without the temporary leaf trust bridge. |
| Automatic NAT recovery | HTTPS egress returned in **2 min 29.191 s**, measured from the NAT A termination request to the first successful private-subnet probe through the same Elastic IP. |
| Earlier supervised SQL recovery, same AZ | **24 min 42.6 s** to fence the source, replace the SQL host in the same zone, restore, run integrity checks, and verify API/KMS access. |
| Earlier supervised SQL recovery, cross-AZ | **41 min 31.5 s** to complete the supervised recovery and verification in another zone. |
| API, SQL, and KMS integration | A synthetic POST/GET round trip through the real API showed persistence and decryption through the SQL/KMS path. |

NAT replacement restores egress within its zone. SQL is single-writer and recovery uses verified restore points. The two supervised SQL times come from the earlier topology, retired in November 2026, and include planned source isolation and cutover. DEV is the demonstrated environment.

## Autonomous SQL recovery on AWS DEV

The [autonomous coordinator](recovery.md#sql-writer-authority) was qualified on AWS DEV in two windows. Each window built the lab from source, ran the scenarios and destroyed the lab afterwards. Both windows together cost less than **8 USD** in AWS charges. Several scenarios passed only after code fixes made during the window; those fixes are in the repository history. Some runs also needed manual operator steps, all recorded in the evidence: resetting the writer authority table between attempts in both windows, settling one stuck effect as not applied, applying two volume tags by hand, resetting the detector state, lowering a continuation counter, and restoring snapshot selectors that a test had changed. The raw evidence (execution histories, receipts and logs) is kept outside the repository.

**29–30 November 2026: the ten runbook scenarios.** Data loss was measured with markers written every minute from ECS through the internal load balancer.

| Scenario | Outcome | Data loss |
| --- | --- | --- |
| First writer in an empty lab | Commissioned in 7.5 min: KMS-issued TLS, schema, DNS, healthy ECS and a first verified backup | Not applicable |
| SQL service stopped | One authorized start; service back in about **2 min** | None |
| Hung guest operating system | A single guest reboot; service back in about 5 min | None |
| Host terminated, same zone | New host on the original data volume, promoted in about **10 min** | None |
| Host lost, original volume ineligible | Detected in 1 min 50 s; an isolated candidate built in the other zone from an EBS snapshot was ready in 8 min and held because promotion was disabled | Not promoted |
| Discard, then a new recovery | Candidate discarded in 1.5 min with no leftover resources; the next incident recovered from the original volume in 9 min | None |
| Zone power interruption (AWS FIS) | Detected in about **2 min** and escalated by email without promoting; the same writer resumed when the zone returned | None |
| Restore from S3 | A candidate restored from a verified S3 backup passed CHECKDB | About 23 min, the age of that backup |
| TLS certificate renewal | Renewed in 2 min, with backups paused and resumed under one lease | None |
| Backup Health | The alarm fired after two 30-minute periods and the email arrived; its return to OK was not observed before teardown | Not applicable |

**2–3 December 2026: re-test of later fixes.** This window checked the corrections to commissioning, discard, promotion and snapshots, and found one more fault.

| Check | Outcome |
| --- | --- |
| First writer with promotion disabled | Commissioned twice, in 9 and 11 min, with no access denials |
| Discard right after an incident ends | Admitted 20 s after the incident execution ended, with the incident lease still valid; confirmed in 92 s |
| Promotion after the old host disappeared | The failed host was gone from EC2 after more than an hour; fencing used its recorded termination time and the new writer took over in the other zone with every ECS task verified |
| EBS snapshots after promotion | The next scheduled snapshot covered the new data volume and the policy stayed enabled |
| Candidate from an EBS snapshot | SQL setup on a freshly created root volume outlasted a fixed timeout and left the candidate unresolved; after the fix, a new candidate was verified in about 6 min |

The coordinator never promoted without positive evidence. When evidence was missing it held the candidate or escalated by email.

For the design behind these results, see [delivery](delivery.md), [security](security.md), and [recovery](recovery.md). The six diagram originals and verification entry points are in the [diagram index](interactive/CURRENT-INDEX.md).
