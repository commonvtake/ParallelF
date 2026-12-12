# ParallelF

Integrated cloud infrastructure and network security platform.

ParallelF is a self-hosted platform that combines a miniature cloud, a WireGuard VPN with a custom control plane, network monitoring and defensive security, an isolated game-security research lab, and a read-only AI investigation assistant, all managed from one dashboard. It is designed to run on a single 16 GB workstation.

[![ci](https://github.com/commonvtake/ParallelF/actions/workflows/ci.yml/badge.svg)](https://github.com/commonvtake/ParallelF/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/commonvtake/ParallelF)](https://github.com/commonvtake/ParallelF/releases)

## Highlights

- **A small IaaS control plane.** Seven services (six in Go, one in Python) behind an API gateway. Every service verifies OpenID Connect tokens itself and owns its own PostgreSQL schema, with a transactional outbox and a hash-chained audit log.
- **Real infrastructure, not mocks.** A node agent drives KVM/libvirt and Docker. A gateway agent drives WireGuard and nftables. A sensor supervises Suricata. In CI, VMs boot and answer ping, VPN devices connect and are revoked in under 10 s, and IDS alerts are attributed to the workload or device that caused them.
- **Security research kept isolated.** A lab environment becomes READY only after the IDS has seen its egress attempts fail. The AI investigator has read-only tools only, and every claim in its report must cite evidence.
- **Tested the way it would fail.** Each pull request starts the whole platform on a KVM host and runs:
  - integration, browser, load and chaos tests;
  - a restore drill;
  - an authorization matrix generated from the code for all 89 routes;
  - fuzzing and a secret scan.

  [Measured results](docs/testing.md): p95 11 ms at 50 requests/s; writes resume 1 s after a PostgreSQL restart; restore in 52 s; the platform's containers peak under 1 GB of RAM.
- **Deployable.** A Helm chart is installed on real k3s in CI with restricted pods and default-deny NetworkPolicies. Terraform covers an AWS demo. A tag-triggered release pipeline builds multi-arch images, signs them with cosign and attaches SBOMs.
- **Threat-modelled.** All 25 STRIDE threats are [mapped to the checks that verify them](docs/security/threat-verification.md), including the ones still open.

Developed with Claude Code as a pair programmer. The [architecture documents](docs/architecture/README.md) and [decision records](docs/adr/README.md) explain each design choice.

## Screenshots

Captured by CI from the running platform (`make screenshots`): a real KVM virtual machine, a WireGuard gateway, Suricata alerts and a lab environment, not mock data.

<table>
  <tr>
    <td width="50%"><a href="docs/images/overview.png"><img src="docs/images/overview.png" alt="Overview: live health of every service and dependency"></a><br><sub><b>Overview</b>: live health of every service, its database and the identity provider</sub></td>
    <td width="50%"><a href="docs/images/cloud-workload.png"><img src="docs/images/cloud-workload.png" alt="Cloud: a running KVM virtual machine with utilisation charts"></a><br><sub><b>Cloud</b>: a KVM VM placed by the scheduler, with its CPU and memory and its state history</sub></td>
  </tr>
  <tr>
    <td><a href="docs/images/network.png"><img src="docs/images/network.png" alt="Network Monitoring: Suricata sensor and attributed alerts"></a><br><sub><b>NetGuard</b>: the Suricata sensor and alerts attributed to the VM or VPN device that caused them</sub></td>
    <td><a href="docs/images/network-incident.png"><img src="docs/images/network-incident.png" alt="An incident with append-only evidence"></a><br><sub><b>Incident</b>: triage with append-only evidence</sub></td>
  </tr>
  <tr>
    <td><a href="docs/images/lab-environment.png"><img src="docs/images/lab-environment.png" alt="Security Lab: an environment and its isolation proof"></a><br><sub><b>Security Lab</b>: READY only after the sensor saw every escape attempt fail</sub></td>
    <td><a href="docs/images/ai-investigation.png"><img src="docs/images/ai-investigation.png" alt="AI Investigator: a validated, approved report"></a><br><sub><b>AI Investigator</b>: every claim checked against cited evidence, then approved by an analyst</sub></td>
  </tr>
  <tr>
    <td><a href="docs/images/vpn.png"><img src="docs/images/vpn.png" alt="VPN: WireGuard gateway and device enrolment"></a><br><sub><b>VPN</b>: the WireGuard gateway; device keys are generated in the browser</sub></td>
    <td><a href="docs/images/grafana-overview.png"><img src="docs/images/grafana-overview.png" alt="Grafana: services up, request rate, latency"></a><br><sub><b>Grafana</b>: dashboards as code over each service's Prometheus metrics</sub></td>
  </tr>
</table>

## Status: v1.0.0

The platform foundation, ParallelF Cloud, ParallelF VPN, ParallelF NetGuard, the Security Lab and the AI Investigator are in place, with metrics and alerting, encrypted backups with a tested restore, a Helm chart for single-node k3s, and Terraform for an AWS demo. Every pull request runs the whole platform on a KVM host and checks it with integration, browser, load and chaos tests ([testing](docs/testing.md)).

| Area | State |
|---|---|
| Sign-in through an OpenID Connect provider (Keycloak), roles and permissions | Working |
| API gateway: token verification, routing, aggregated platform status | Working |
| `pf-core` (Go): caller profile, projects, transactional event outbox on PostgreSQL | Working |
| AI Investigator (`pf-aid`, Python/FastAPI): read-only investigation of an incident through six bounded tools, a report whose every claim is checked by a deterministic citation validator, approval onto the incident; Claude with an API key, or an offline investigator without one ([guide](docs/ai.md)) | Working |
| ParallelF Cloud: KVM VMs and Docker containers on a registered host, scheduling, quotas, NAT/isolated/lab networks, metrics, audit log ([guide](docs/cloud.md)) | Working on one host |
| ParallelF VPN: WireGuard enrolment with device-side keys, step-up activation that expires in the kernel, default-deny policies, sub-second revocation ([guide](docs/vpn.md)) | Working on one gateway |
| ParallelF NetGuard: Suricata on the VPN interface and Cloud bridges only, attribution to workloads and VPN devices, five detectors, alert triage, incidents with append-only evidence, signed discovery scopes ([guide](docs/netguard.md)) | Working on one sensor host |
| Security Lab: disposable environments that are READY only once the sensor has seen their egress attempts fail, five educational C targets with a mitigation matrix, experiments and findings carried to verified ([guide](docs/lab.md)) | Working; one profile (`isolated-vm`), Unity target deferred |
| Dashboard: Overview, Cloud, VPN, Network Monitoring, Security Lab, AI Investigator and Settings | Working |
| Observability: Prometheus metrics from every service, seven unit-tested alert rules, Grafana dashboards as code ([guide](docs/deployment.md#observability)) | Working (`make obs-up`) |
| Backups: per-schema `pg_dump` encrypted with age, verified restore, destructive restore drill in CI ([runbook](docs/runbooks/restore.md)) | Working |
| Helm chart for k3s (lab-prod): Pod Security `restricted`, default-deny NetworkPolicies, backup CronJob; installed on a real k3s in CI ([guide](docs/deployment.md#kubernetes-the-helm-chart-lab-prod)) | Working on one node |
| AWS demo (Terraform): WireGuard-only security group, SSM instead of SSH, no NAT gateway, budget alarms ([guide](docs/deployment.md#aws-demo-terraform)) | Validated and scanned in CI; not yet applied |
| Testing: an authorization matrix generated from the code for all 89 routes, k6 load test, chaos (PostgreSQL restart under writes, control plane and agent killed mid-provision), fuzzing, a secret scan, and all 25 STRIDE threats mapped to their checks ([testing](docs/testing.md), [threat verification](docs/security/threat-verification.md)) | Working in CI |
| Release pipeline: multi-arch images to GHCR with SBOM, scan, cosign signature; Helm chart as OCI artifact | Written; runs on the first version tag |
| Event bus (NATS JetStream), MFA policy, platform-wide audit log | Not implemented; see the [roadmap](docs/architecture/10-roadmap-and-acceptance-criteria.md) |

## What runs locally

```mermaid
flowchart LR
    B["Browser"] -->|"session cookie"| D["pf-dashboard<br/>Next.js, :3000"]
    B -->|"sign-in redirect"| K["Keycloak<br/>OIDC provider, :8080"]
    D -->|"Bearer access token"| G["pf-gateway<br/>Go, :8000"]
    D -->|"code exchange, refresh"| K
    G --> C["pf-core<br/>Go"]
    G --> CL["pf-cloudd<br/>Go"]
    G --> A["pf-aid<br/>Python / FastAPI"]
    C --> P[("PostgreSQL<br/>schemas core, cloud, vpn, netguard, lab, ai")]
    G --> VP["pf-vpnd<br/>Go"]
    CL --> P
    VP --> P
    G --> NG["pf-netguardd<br/>Go"]
    NG --> P
    G --> LB["pf-labd<br/>Go"]
    LB --> P
    LB -->|"lab networks only"| CL
    LB -->|"isolation evidence"| NG
    A --> P
    A -->|"read-only tools"| NG
    N["pf-node-agent<br/>on the compute host"] -->|"desired-state sync"| CL
    N --> V["libvirt / KVM, Docker"]
    WA["pf-wg-agent<br/>on the gateway host"] -->|"long-poll sync"| VP
    WA --> WG["WireGuard, nftables"]
    NS["pf-ng-sensor<br/>Suricata on wg-pf0, pfbr-*"] -->|"event batches"| NG
    G -. "signing keys (JWKS)" .-> K
    C -. "signing keys (JWKS)" .-> K
    A -. "signing keys (JWKS)" .-> K
```

Every service verifies the access token itself; the gateway is not a trusted hop. The browser never receives a token: the dashboard server keeps tokens in a server-side session and gives the browser an HttpOnly cookie.

## Quick start

You need Docker Engine with the Compose plugin, GNU Make, curl and about 3 GB of free memory. On Windows, work inside WSL2 and clone the repository into the Linux filesystem.

```sh
git clone https://github.com/commonvtake/ParallelF.git
cd ParallelF
make up        # creates .env with generated secrets, builds, starts, waits until ready
make verify    # smoke test: identity provider -> gateway -> services -> database
```

To run workloads, turn this machine into a compute host (Linux with KVM; see the [Cloud guide](docs/cloud.md)):

```sh
make cloud-host-setup   # KVM, libvirt, QEMU (sudo, once)
make agent-install      # the node agent under systemd (sudo)
make verify-cloud       # one VM: create, run, ping, stop, start, delete
```

To use the VPN, make the host a WireGuard gateway ([VPN guide](docs/vpn.md)):

```sh
make vpn-gateway-setup  # wireguard-tools, nftables, conntrack (sudo, once)
make wg-agent-install   # the gateway agent under systemd (sudo)
make verify-vpn         # enrol a device, connect, activate, revoke
```

To monitor those networks, add the sensor ([NetGuard guide](docs/netguard.md)):

```sh
make ng-sensor-setup    # Suricata; disables the distribution's own Suricata service (sudo, once)
make ng-sensor-install  # the sensor under systemd (sudo)
make verify-netguard    # IDS canaries, port scan, DNS anomaly, attribution, incident, signed scope
```

With both in place, the Security Lab works ([Security Lab guide](docs/lab.md)):

```sh
make lab-targets        # educational targets: mitigation matrix and exploit-checks, no network
make verify-lab         # an environment proven isolated, a finding carried to verified, teardown
```

And the AI Investigator can investigate the incident `verify-netguard` left behind ([AI guide](docs/ai.md)); set `PF_ANTHROPIC_API_KEY` in `.env` to use Claude instead of the offline investigator:

```sh
make verify-ai          # a validated, fully cited report, approved onto the incident
```

Operations ([deployment guide](docs/deployment.md)):

```sh
make obs-up && make verify-obs   # Prometheus :9090, Grafana :3001; ServiceDown fires when pf-cloudd stops
make backup                      # age-encrypted dump of every schema (make backup-key first)
make restore-drill               # DESTRUCTIVE: delete the database volume, restore, prove nothing was lost
make deploy-labprod              # the Helm chart on a single-node k3s
```

Then open <http://localhost:3000> and sign in as `owner` (full access) or `viewer` (read-only). Their generated passwords are `PF_DEV_OWNER_PASSWORD` and `PF_DEV_VIEWER_PASSWORD` in `.env`.

| URL | What |
|---|---|
| <http://localhost:3000> | Dashboard |
| <http://localhost:8000> | API gateway ([OpenAPI contract](api/openapi/parallelf.v1.yaml)) |
| <http://localhost:8080> | Keycloak admin console (user `admin`, password `KC_BOOTSTRAP_ADMIN_PASSWORD` in `.env`) |

`make down` stops the stack and keeps its data; `make clean` also deletes the data. `make help` lists every task.

The first `make up` downloads base images and builds eight images, which takes several minutes. All ports are published on `127.0.0.1` only.

## Repository layout

| Path | Contents |
|---|---|
| `api/openapi/` | HTTP API contract (OpenAPI 3.1), the source of the dashboard's types |
| `api/proto/`, `api/events/` | Versioned event schemas (Protobuf) and the event envelope |
| `pkg/` | Shared Go packages: configuration, logging, HTTP building blocks, authentication, authorization, IDs |
| `services/core/` | `pf-core` (Go) and its SQL migrations |
| `services/cloud/` | `pf-cloudd` (Go): cloud API, scheduler, store and migrations |
| `services/node-agent/` | `pf-node-agent` (Go, standard library only): runs on compute hosts, drives libvirt and Docker |
| `services/vpn/` | `pf-vpnd` (Go): devices, activations, policies, gateway sync, store and migrations |
| `services/vpn-agent/` | `pf-wg-agent` (Go, standard library only): runs on the gateway, drives WireGuard and nftables |
| `services/netguard/` | `pf-netguardd` (Go): ingest, attribution, detectors, alerts, incidents, evidence, scopes, store and migrations |
| `services/netguard-sensor/` | `pf-ng-sensor` (Go, standard library only): supervises Suricata, ships EVE events, runs signed discovery scopes |
| `services/lab/` | `pf-labd` (Go): lab environments and their isolation proof, target catalogue, experiments, findings, store and migrations |
| `lab/targets/` | Educational vulnerable programs with fixes, exploit-checks and the mitigation-matrix runner |
| `services/gateway/` | `pf-gateway` (Go) |
| `services/ai/` | `pf-aid` (Python, FastAPI): tool layer, engines, citation validator, store and migrations |
| `python/pf_common/` | Shared Python package: settings, logging, authentication, FastAPI application factory |
| `web/dashboard/` | Dashboard (Next.js, React, TypeScript) and its Playwright tests |
| `deploy/` | Compose stack, Dockerfiles, PostgreSQL roles, Keycloak realm, systemd units, observability (Prometheus rules, Grafana), Helm chart, Terraform, AppArmor profile |
| `tests/integration/` | API tests that run against the live stack |
| `scripts/dev/` | Environment generation, readiness wait, token and smoke-test scripts |
| `docs/` | [Developer guide](docs/dev-setup.md), [architecture](docs/architecture/README.md), [decision records](docs/adr/README.md), [testing](docs/testing.md), [demo walkthrough](docs/demo.md), [changelog](CHANGELOG.md) |

## Development

The [developer guide](docs/dev-setup.md) covers the toolchain, configuration reference, how sign-in works, adding an endpoint or migration, logging, and troubleshooting.

```sh
make setup             # install Python and dashboard dependencies
make lint              # Go, Python, TypeScript and contract linters
make test              # unit tests: Go, Python, dashboard
make test-integration  # API tests against the running stack
make test-e2e          # browser tests against the running stack
make load-test         # k6: 50 authenticated reads per second, p95 < 300 ms
make chaos             # DISRUPTIVE: failures mid-operation, then checks convergence
make check-threats     # every STRIDE threat maps to tests that exist
```

Continuous integration runs the same commands on every pull request, including a job that builds the images, starts the Compose stack on a KVM host and runs the smoke, integration, browser, load and chaos tests against it.

## Security notes for the local stack

- The Keycloak realm in `deploy/keycloak/realm/` is for local development. It contains two test users and a public client (`parallelf-dev-cli`) with the password grant enabled so scripts can obtain tokens. Neither belongs in a real deployment.
- Keycloak runs in development mode over plain HTTP with an embedded database, and the realm is re-imported whenever its container is recreated.
- Secrets are generated into `.env`, which git ignores. Nothing in the repository is a usable credential.

## Scope and ethics

All security work is limited to networks and software owned by the project author, under the [rules of engagement](docs/security/rules-of-engagement.md). The project builds defences. It does not build anti-cheat bypasses, stealth tooling, or capabilities aimed at third-party systems.
