# Architecture Decision Records

Format: [MADR](https://adr.github.io/madr/)-style, short. One decision per file. Status values: Proposed · Accepted · Superseded by ADR-XXXX.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-decisions-local-first.md) | Record decisions; local-first, cost-conscious platform | Accepted |
| [0002](0002-nats-jetstream.md) | NATS JetStream as the event backbone | Accepted |
| [0003](0003-modular-monolith-per-domain.md) | Modular monolith per bounded context | Accepted |
| [0004](0004-postgres-schema-per-service.md) | One PostgreSQL instance, schema per service | Accepted |
| [0005](0005-custom-go-gateway.md) | Custom Go API gateway | Accepted |
| [0006](0006-level-triggered-reconciliation.md) | Level-triggered reconciliation for agents | Accepted |
| [0007](0007-own-orchestrator-k3s-for-platform.md) | Own workload orchestrator; k3s only for deploying the platform | Accepted |
| [0008](0008-identity-service.md) | Own identity service on standard primitives | Superseded by ADR-0011 |
| [0009](0009-postgres-first-telemetry.md) | Postgres-first telemetry; OpenSearch optional | Accepted |
| [0010](0010-read-only-ai-with-citation-validation.md) | Read-only AI with deterministic citation validation | Accepted |
| [0011](0011-keycloak-oidc-provider.md) | Keycloak as the OpenID Connect provider | Accepted |
| [0012](0012-single-go-module-and-make.md) | One Go module and Make for Phase 1 | Accepted |
| [0013](0013-cloud-phase-2-agent-protocol-and-runtimes.md) | Cloud Phase 2: HTTP agent protocol, CLI-driven runtimes, one runtime per network | Accepted |
| [0014](0014-vpn-phase-3-long-poll-and-cli-firewall.md) | VPN Phase 3: long-poll sync, CLI-driven WireGuard and nftables | Accepted |
| [0015](0015-netguard-phase-4-suricata-sensor-and-outbox-attribution.md) | NetGuard Phase 4: one Suricata sensor, HTTP batches, outbox attribution, Go detectors | Accepted |
| [0016](0016-security-lab-phase-5-go-labd-and-telemetry-proven-isolation.md) | Security Lab Phase 5: pf-labd in Go, isolation proven from NetGuard telemetry, a least-privilege service account | Accepted |
| [0017](0017-ai-investigator-phase-6-offline-engine-and-direct-messages-api.md) | AI Investigator Phase 6: two engines behind one tool layer, the Messages API over HTTP, approval with the analyst's token | Accepted |
| [0018](0018-devops-phase-7-stdlib-metrics-k3s-chart-terraform-demo.md) | DevOps Phase 7: standard-library metrics, one Helm chart checked on real k3s, a Terraform demo validated but not applied in CI | Accepted |
| [0019](0019-testing-phase-8-generated-authz-matrix-chaos-and-threat-map.md) | Testing Phase 8: an authorization matrix generated from code, chaos in CI, and a checked threat map | Accepted |

Template: copy `0000-template.md`, increment the number, keep it under one page.
