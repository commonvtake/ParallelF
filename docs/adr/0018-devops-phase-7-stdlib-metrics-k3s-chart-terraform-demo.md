# ADR-0018: DevOps Phase 7: standard-library metrics, one Helm chart checked on real k3s, a Terraform demo that is validated but not applied in CI

- Status: Accepted
- Date: 2026-12-12

## Context
Phase 7 makes ParallelF operable outside a developer's Compose stack. That means metrics and alerts ([M6](../architecture/10-roadmap-and-acceptance-criteria.md)), a production-like single-node deployment with backups ([M14](../architecture/10-roadmap-and-acceptance-criteria.md)), an AWS demo as code ([M15](../architecture/10-roadmap-and-acceptance-criteria.md)), and signed release images ([08 §8](../architecture/08-infrastructure.md)). Everything should be checked by CI, as earlier phases were, and nothing should claim a result that was not measured.

## Decision
1. **Metrics without a client library.** `pkg/metrics` (Go) and `pf_common.metrics` (Python) write the Prometheus text format with the standard library: request counters and latency histograms by listener, method, low-cardinality route and status; build and process gauges; and scrape-time domain gauges (open NetGuard alerts, sensor report age, Lab environments, AI investigation outcomes, tokens and tool calls). Go services serve them on a separate, unpublished listener (`:9100`). The gateway's public port therefore never exposes them.
2. **Alert rules are unit-tested.** `promtool test rules` runs in CI. `make verify-obs` stops pf-cloudd on the live stack and waits for `ServiceDown` to fire and resolve. Grafana dashboards and the data source are provisioned from the repository.
3. **Backups are encrypted to an age public key** per schema, with a manifest of SHA-256 sums. A destructive restore drill runs in CI after every other test: back up, delete the volume, restore, check the marker and every audit chain.
4. **One Helm chart** for lab-prod. It is installed in CI on a real k3s with Pod Security `restricted` enforced. The job then smoke-tests it, probes the NetworkPolicy, upgrades it to show no change, and checks that a backup decrypts. Supporting choices:
   - Migration and db-init Jobs are named by a content hash, so an unchanged upgrade touches nothing.
   - Init containers wait for PostgreSQL, the roles and the expected migration version instead of relying on restart backoff.
   - Readiness is awaited with kubectl rather than `helm --wait`, because local-path storage binds the backup volume only when the first backup runs.
5. **The AWS demo is Terraform that CI validates but does not apply.** CI runs fmt, validate, tflint and `trivy config`, with every exception documented. The security group admits only UDP 51820, the node has no SSH (SSM only) and requires IMDSv2, there is no NAT gateway, and budget alarms fire at USD 5 and 10. CI has no AWS credentials, and a real apply costs money, so applying is a manual step (`make aws-up` / `make aws-down`). `aws-down` ends with `aws-verify-clean`.
6. **Release images** are multi-architecture, carry an SBOM and provenance, are scanned (a fixable critical vulnerability fails the release), signed with cosign keyless, and pushed to GHCR on a version tag. The chart is pushed as an OCI artifact. The PR pipeline builds and scans the same images for amd64. The push, sign and multi-architecture steps run only on a tag.

## Alternatives considered
- `prometheus/client_golang`: the standard, but a dependency tree for two metric types and an exposition format that fits in 200 lines.
- Helm hooks for migrations: post-install hooks run after `--wait`, which deadlocks with services that are ready only after migrating.
- Applying Terraform in CI with an AWS account: real evidence for M15, but it needs long-lived cloud credentials in CI and costs money on every PR.

## Consequences
- Positive: one dashboard covers Go and Python services. Alerting, restore and the chart are tested on every PR, not described.
- Negative: the AWS environment's first apply is unproven until someone runs it. Release signing is unproven until the first tag. Keycloak runs in development mode with the realm as code, which is fine for a single-node demo but has no high availability. Agents still install as systemd services on the node, outside the chart.
- Revisit when an AWS account is available for a recorded demo (record cost and timings in the README), or when a second node appears.
