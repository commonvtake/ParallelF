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

Filled in from CI; see the pull request for the run.
