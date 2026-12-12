# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-12

The first release. All eight build phases are complete. Each one was merged
as its own pull request, with CI green on the KVM-backed stack.

### Platform foundation (Phase 1, #2)
- Keycloak OpenID Connect sign-in, with roles and permissions.
- The Go API gateway, and `pf-core` with projects and a transactional outbox.
- PostgreSQL with a schema and least-privilege roles for each service.
- A Next.js dashboard with server-side sessions.
- OpenAPI and Protobuf contracts.

### ParallelF Cloud (Phase 2, #3)
- KVM VMs and Docker containers on a registered host.
- Scheduling, quotas, and NAT, isolated and lab networks.
- A reconciling node agent.
- Metrics, and a hash-chained audit log.

### ParallelF VPN (Phase 3, #4)
- WireGuard enrolment with keys generated on the device.
- Step-up activation that expires in the kernel.
- Default-deny policies enforced with nftables.
- Revocation in under 10 s.

### ParallelF NetGuard (Phase 4, #5)
- Suricata on the VPN interface and the Cloud bridges.
- Attribution of alerts to workloads and devices.
- Five detectors, plus triage, incidents and append-only evidence.
- Signed discovery scopes.

### Security Lab (Phase 5, #6)
- Disposable environments that are READY only once NetGuard has seen their egress attempts fail.
- Educational C targets with a mitigation matrix.
- Experiments, and findings carried through to verified.

### AI Investigator (Phase 6, #7)
- A read-only investigation through six bounded tools.
- A deterministic citation validator.
- Claude through the Messages API, or an offline engine.
- Approval onto the incident.

### Deployment and DevOps (Phase 7, #8)
- Prometheus metrics from every service, seven unit-tested alert rules, and Grafana dashboards.
- age-encrypted backups and a restore drill.
- A Helm chart for k3s: restricted pods, default-deny NetworkPolicies, and a backup CronJob.
- Terraform for an AWS demo.
- A release pipeline: signed multi-arch images and the chart as an OCI artifact.

### Full integration and testing (Phase 8, #9)
- An authorization matrix generated from the code, covering all 89 routes and four identities.
- Brute-force lockout and single-use refresh tokens.
- A k6 load test, and chaos tests for PostgreSQL, pf-cloudd and the node agent.
- Fuzzing, a gitleaks scan of the full history, and a wildcard-listener check.
- A memory sampler.
- A threat-verification map, checked in CI.

### Known gaps
- Desired state sent to agents is not signed (threat #10).
- MFA is not enforced.
- There is no NATS event bus: services use transactional outboxes and HTTP agent APIs.
- See [threat verification](docs/security/threat-verification.md) for every
  partial or open item.

[1.0.0]: https://github.com/commonvtake/ParallelF/releases/tag/v1.0.0
