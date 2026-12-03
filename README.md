# Cloud Resilience Laboratory

How do you ship a change to a private application, verify it with its real dependencies, and recover service when its network or database fails? I designed and implemented this AWS lab to exercise those three problems end to end.

A .NET 10 API on ECS Fargate encrypts short text with AWS KMS and stores the ciphertext in SQL Server Express on EC2. Terraform and Terragrunt define the infrastructure. GitHub Actions demonstrated blue/green delivery to DEV using immutable container images.

**[Text Demo](https://d20ioz705caon7.cloudfront.net/demo)** · **[Architecture Explorer](https://d20ioz705caon7.cloudfront.net/architecture)** · **[Technical guides](docs/README.md)**

The public demo uses synthetic data in browser memory. Its static hosting runs independently of the ECS and SQL laboratory.

This repository is a reviewed public snapshot of a project developed in a private repository. GitHub Actions is disabled here on purpose so the workflows cannot operate AWS; they remain available for review. The [publication provenance](docs/publication-provenance.md) explains what changed for publication.

[![Architecture Explorer showing how SQL recovery decides](docs/assets/architecture-explorer.png)](https://d20ioz705caon7.cloudfront.net/architecture)

## Results

Observed on AWS DEV; the [results](docs/RESULTS.md) give the conditions behind each number.

- **NAT recovery:** private HTTPS egress returned in 2 min 29 s after a NAT instance was replaced.
- **SQL service failure:** the coordinator restarted SQL in about 2 min.
- **SQL host lost:** a new host on the original data volume took over in about 10 min with no data loss.
- **Zone outage simulated with AWS FIS:** detected in about 2 min and escalated by email instead of promoting without evidence.
- **Cross-zone replacement:** an isolated candidate built from an EBS snapshot in the other zone was promoted by an operator continuation after the failed host had disappeared from EC2.
- **Delivery:** blue/green deployment and rollback to DEV by immutable image digest.
- **Cost:** the two AWS test windows cost less than 8 USD together, and the lab was destroyed after each one.

## Architecture

```mermaid
flowchart LR
  Client[HTTPS client] --> APIGW[API Gateway]
  APIGW -->|VPC Link| ALB[Internal ALB]
  ALB --> ECS[ECS Fargate · .NET 10]
  ECS -->|Encrypt and decrypt| KMS[AWS KMS]
  ECS -->|Strict SQL TLS| SQL[SQL Server Express on EC2]
  SQL -->|Hourly verified backups| S3[Versioned S3 · SSE-KMS]
  SQL -->|Scheduled snapshots| EBS[EBS snapshots]
  Detector[Detector Lambda] -.->|Probes| SQL
  Detector -->|Incident via EventBridge| SFN[Step Functions coordinator]
  SFN --> Gateway[Effect gateway Lambda]
  Gateway --> Authority[(DynamoDB writer authority)]
  Gateway -->|SSM, EC2, Route 53| SQL
  ECS -.->|Private egress| NAT[NAT instance per zone]
```

| Capability | Design |
| --- | --- |
| Private runtime | Application and database subnets span two Availability Zones. Security groups restrict traffic between components. |
| Controlled delivery | The pipeline deploys an ECR digest to the inactive ECS color, checks SQL and KMS readiness, then shifts traffic and drains the previous tasks. |
| Automatic NAT recovery | Each Availability Zone has its own Auto Scaling group and NAT recovery handlers to restore private egress after instance replacement. |
| Autonomous SQL recovery | A detector reports failures to a Step Functions coordinator. It repairs the existing writer or promotes an isolated replacement after positive fencing and data verification, and confirms a first verified backup before releasing it. A DynamoDB writer authority records every effect. |

SQL Server Express runs on EC2 rather than RDS to keep costs low and to own the recovery path end to end.

## Stack

| Area | Services and tools |
| --- | --- |
| Application | .NET 10 API, SQL Server Express 2022 on Ubuntu, Node.js static demo |
| Infrastructure as code | Terraform, Terragrunt, Packer for the SQL image |
| Runtime | API Gateway, VPC Link, internal ALB, ECS Fargate, ECR, EC2 Auto Scaling, Route 53 private zone |
| Security | AWS KMS, Secrets Manager, IAM, SQL TLS from a KMS-backed private CA |
| Recovery and operations | Lambda (.NET and Python), Step Functions, EventBridge, DynamoDB, SSM Run Command, S3, EBS snapshots with Data Lifecycle Manager, CloudWatch, SNS |
| Delivery and testing | GitHub Actions, Docker, AWS Fault Injection Service for the zone outage test |

## Status and limits

- The AWS lab is retired. It was rebuilt from source for each test window and destroyed afterwards. Only the DEV environment ran and was tested; the PROD runtime was never deployed.
- SQL is a single writer by design, with no high availability or point-in-time restore. Automatic failover on a real zone impairment is untested: AWS FIS cannot mark a zone as impaired, so the simulated outage escalated to the operator. Cross-zone replacement from an EBS snapshot was tested.
- The DEV API has no authentication, so the lab and the demo use synthetic data only.

## Repository map

| Folder | Contents |
| --- | --- |
| `demo-api/` | .NET 10 API, its tests and container image |
| `terraform/` | Terragrunt configuration, the security root and the DEV layers |
| `operations/` | SQL backup producer, SQL image build, TLS tooling and the SQL incident detector |
| `scripts/` | Python for delivery, NAT recovery, the SQL recovery coordinator and the test suites |
| `portfolio/` | Static text demo and Architecture Explorer |
| `docs/` | Guides, results and diagram sources |
| `.github/` | CI/CD workflows |
| `ci/` | Contracts and schemas checked by the CI gates |
| `specs/` | Design specifications for IAM hardening and CD test enforcement |

## Run the demo locally

From the repository root, with Node.js 20 or later:

```sh
node portfolio/product/server.mjs
```

Open [Text Demo on port 4182](http://127.0.0.1:4182/demo). The demo runs without AWS credentials, a database, or a package installation.

## Technical guides

[Architecture](docs/architecture.md) · [Delivery](docs/delivery.md) · [Security](docs/security.md) · [Recovery](docs/recovery.md) · [Local development and tests](docs/development.md) · [Observed results](docs/RESULTS.md)

## License

The original code and documentation are available under the [MIT license](LICENSE). The Archify code embedded in the generated diagrams under `docs/interactive` keeps [Archify's license](docs/interactive/ARCHIFY-LICENSE.txt), and the Sora fonts keep the [SIL Open Font License](portfolio/product/fonts/OFL.txt).
