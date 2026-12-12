# Testing

How ParallelF is tested, what each layer proves, and the measured results
from CI. Every number below comes from a CI run on a GitHub-hosted runner
(4 vCPU, 16 GB RAM, nested KVM), the same size as the target workstation.

## Layers

| Layer | Command | Where it runs | What it proves |
|---|---|---|---|
| Unit (Go) | `go test -race ./...` | CI Go job | Domain rules, handlers, agents against fakes; PostgreSQL store tests on a real database, run twice to prove they are repeatable |
| Unit (Python) | `uv run pytest` | CI Python job | `pf_common` (token verification, metrics) and `pf-aid` (tools, validator, both engines) |
| Unit (dashboard) | `pnpm test` | CI Dashboard job | Formatting, escaping, session and redirect logic |
| Fuzz | `go test -fuzz` (45 s per target) | CI Go job | Suricata EVE parser and libvirt domain XML builder never crash or change structure on hostile input |
| Contracts | `make lint-contracts` | CI Contracts job | OpenAPI and Protobuf lint, breaking-change check, generated code up to date |
| Smoke and verify | `make verify`, `verify-cloud`, `verify-vpn`, `verify-netguard`, `verify-lab`, `verify-ai` | CI Stack job | Each subsystem end to end on a real host: a VM boots and answers ping, a WireGuard device connects and is revoked, Suricata alerts are attributed, a lab environment proves its isolation, an investigation is validated |
| Integration | `make test-integration` | CI Stack job | API behaviour against the running stack, including the generated authorization matrix and identity-provider hardening |
| End-to-end | `make test-e2e` | CI Stack job | The dashboard in Chromium (Playwright), signed in through Keycloak |
| Load | `make load-test` | CI Stack job | 50 authenticated reads per second for 60 s through the gateway |
| Chaos | `make chaos` | CI Stack job | Convergence after PostgreSQL, pf-cloudd and node-agent failures mid-operation |
| Observability | `make verify-obs` | CI Stack job | Every target scraped, an alert fires when a service stops and resolves when it returns |
| Restore drill | `make restore-drill` | CI Stack job | Backup, volume deleted, restore: nothing acknowledged is lost, every audit chain verifies |
| Kubernetes | `scripts/ci/k3s-e2e.sh` | CI Kubernetes job | The Helm chart on real k3s with restricted pods and default-deny NetworkPolicies |
| Security | `check_threats.py`, gitleaks, govulncheck, Trivy, `check_listeners.py` | CI Ops, Go, Kubernetes and Stack jobs | See [threat verification](security/threat-verification.md) |

## The authorization matrix

`tests/integration/test_authz_matrix.py` (threat model #6) does not use a
hand-written list of routes. `tests/integration/route_table.py` parses the
route registrations out of the Go services' source and the FastAPI
decorators out of `pf-aid`, together with the permission each route demands.
The test then checks:

- the routes in code and the operations in OpenAPI are the same 89;
- every route answers 401 without a token;
- for the owner, the viewer and the two service accounts (`parallelf-labd`,
  `parallelf-aid`), using the permissions `GET /core/me` reports: a route
  whose permission is missing answers 403, and one whose permission is held
  gets past authorization.

Requests carry random IDs and empty bodies, so a permitted write fails
validation or lookup and changes nothing; the test asserts that no
permitted write succeeds. A new route without a permission check, or an
OpenAPI operation without a route, fails the test.

## Load test

`scripts/load/reads.js` (k6) sends a constant 50 requests per second for
60 seconds, spread over twelve read endpoints (lists and overviews of every
subsystem), each with the owner's token. Every request is verified by the
gateway and authorized again by the service, and most reach PostgreSQL.
The run fails above a p95 of 300 ms, at 1 % errors, or if k6 cannot keep
the rate.

## Chaos

`scripts/dev/chaos.py` runs three scenarios with the same acceptance: the
platform converges within two minutes, every write the API acknowledged
survives, nothing is duplicated, and every audit chain still verifies.

1. **PostgreSQL restart under writes.** Two writers create projects and
   enrol VPN devices while PostgreSQL restarts. A failed request is retried
   with the same slug or key, so a write that committed before its answer
   was lost is caught as 409 rather than written twice.
2. **pf-cloudd killed mid-provision.** SIGKILL as soon as the agent has
   started creating a VM on the host (its instance directory exists); the
   VM still reaches RUNNING and exactly one libvirt domain exists for it.
3. **Node agent restarted mid-provision.** The agent itself is restarted at
   the same point; it resumes the half-created VM, which reaches RUNNING
   with exactly one domain.

`RUNS=n make chaos` repeats them locally; CI runs each once.

## Memory

`scripts/ci/ram_sampler.py` samples the host and every container every five
seconds for the whole Stack job, from the first `make up` to the restore
drill, and reports the peaks. It fails if the platform's containers ever
use more than 8 GiB, half of the 16 GB budget, which leaves the rest for
VMs and the operating system.

## Coverage

The Go job prints statement coverage for each service and shared package.
Python and dashboard coverage are not measured yet (no coverage tool is in
the lockfiles).

## Results

From CI run 49025114719 on commit `af274d8` (pull request #9), every job
green. Nothing here is from a local machine.

| Check | Result |
|---|---|
| Integration tests | 81 passed in 6 min 12 s (73 before Phase 8; new: the 6 authorization-matrix tests and 2 identity tests) |
| Authorization matrix | 89 routes; code and OpenAPI match both ways; 401 on every route without a token; owner, viewer, `parallelf-labd` and `parallelf-aid` each refused (403) exactly where the permission is missing |
| Identity hardening | Not locked after 4 spaced failures, locked after the 5th, right password refused while locked, unlock restores it; a used refresh token is refused (`invalid_grant`) |
| End-to-end (Playwright) | 20 passed in 47 s |
| Subsystem checks | verify 23, cloud 13, VPN 11, NetGuard 14, lab 14, AI 9: all passed |
| Load test | 3,001 requests at 50.0/s, 0 failures, p50 1.38 ms, p95 11.33 ms, p99 13.64 ms, max 20.03 ms (target p95 < 300 ms) |
| Chaos: PostgreSQL restart | Writes resumed 1.0 s after PostgreSQL came back (1.5 s including the restart); 3 failed attempts retried; all 40 acknowledged projects and 8 VPN enrolments present exactly once; every audit chain valid |
| Chaos: pf-cloudd SIGKILL | Struck with the VM's domain defined but not started; RUNNING 1 s after pf-cloudd restarted; exactly one libvirt domain |
| Chaos: node agent restart | Struck at the same point; RUNNING 1 s later; exactly one libvirt domain |
| Observability | 7 passed: ServiceDown fired 75 s after pf-cloudd stopped, resolved 20 s after it started; gateway p95 for `/core/me` 5 ms |
| Restore drill | 5 passed: recovery 52 s (RTO target 1 h); audit chains cloud 71, vpn 44, network 29, lab 24, ai 9, none lost |
| Listening sockets | 24 listening, 6 on a wildcard address, all expected: WireGuard (UDP 51820), libvirt's DHCP server, bound to its bridges, and the runner's own sshd |
| Peak memory | Platform containers 950 MiB at peak (Keycloak 603, dashboard 100, Grafana 100, PostgreSQL 79, pf-aid 64, Prometheus 37, each Go service 9 to 12); the whole host 2,931 MiB at peak, including the VMs, over 142 samples |
| Fuzzing | `FuzzParse` (EVE): 3.06 M executions in 45 s; `FuzzDomainDocument`: 125 k executions in 46 s; no failures |
| Secret scan | gitleaks: 83 commits, no leaks; the seeded fake AWS key was caught |
| Threat map | 25 threats: 16 verified, 6 partial, 2 adapted, 1 open; every reference resolves |

Go statement coverage (total 55.5 %):

| Package | Coverage | | Package | Coverage |
|---|---|---|---|---|
| services/node-agent | 68.9 % | | pkg/ids | 97.8 % |
| services/lab | 64.8 % | | pkg/logging | 95.0 % |
| services/cloud | 64.1 % | | pkg/authz | 93.9 % |
| services/netguard | 59.7 % | | pkg/authn | 93.8 % |
| services/vpn | 57.9 % | | pkg/metrics | 91.0 % |
| services/core | 55.0 % | | pkg/ngsensor | 89.4 % |
| services/vpn-agent | 51.3 % | | pkg/config | 87.3 % |
| services/netguard-sensor | 36.0 % | | pkg/httpx | 85.3 % |
| services/gateway | 15.8 % | | pkg/auditlog | 23.1 % |
| | | | pkg/outbox | 0.0 % |

`pkg/outbox` and `pkg/auditlog/pgaudit` have no package tests of their own;
they are exercised through the services' PostgreSQL store tests, which
count towards the services, not the packages. The gateway's proxying is
covered by the integration tests rather than unit tests.

What was found: the first run of the authorization matrix failed for both
service accounts on `GET /system/status`. The route table had recorded that
route as open to any signed-in caller, but the gateway requires
`system.status.read`; the table now reads the gateway's own registrations.
