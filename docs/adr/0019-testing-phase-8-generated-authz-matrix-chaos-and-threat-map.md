# ADR-0019: Testing Phase 8: an authorization matrix generated from code, chaos in CI, and a checked threat map

- Status: Accepted
- Date: 2026-12-12

## Context
Phase 8 has to show that the subsystems work together and that the
security mitigations in the threat model are real. Three risks shaped the
choices: a hand-written list of routes for authorization tests drifts from
the code; failure handling (PostgreSQL restarts, crashed control planes)
was only covered for clean restarts; and the threat model listed
verifications that nobody checked had been written.

## Decision
- The authorization test derives its route table from the services' source
  (Go `Register` functions, FastAPI decorators) and asserts it equals the
  OpenAPI operations, then calls every route as four identities using the
  permissions `/core/me` reports. Adding a route without a permission check,
  or an operation without a route, fails CI.
- Load (k6, 50 rps) and chaos (PostgreSQL restart under writes, SIGKILL of
  pf-cloudd and a node-agent restart mid-provision) run in the Stack job on
  every pull request, once each, against the real host.
- `docs/security/threat-verification.md` maps each of the 25 STRIDE threats
  to evidence with one of four statuses (Verified, Partial, Adapted, Open);
  `scripts/ci/check_threats.py` fails CI if a reference stops resolving.
- Keycloak's brute-force lockout and single-use refresh tokens are turned on
  and tested, rather than documented as planned.

## Alternatives considered
- A permission matrix kept in YAML (the original plan): one more file that
  can disagree with the code; parsing the registrations makes the code the
  source of truth and the OpenAPI comparison catches drift either way.
- Chaos with a dedicated tool (Chaos Mesh, Pumba): needs Kubernetes or more
  moving parts; `docker compose kill` and `systemctl restart` reproduce the
  failures that matter on a single host.
- Marking every threat "Verified" by pointing at nearby tests: rejected;
  Partial and Open entries stay visible so they are not mistaken for done.

## Consequences
- Positive: authorization, failure recovery and the threat model are checked
  on every pull request, with numbers recorded in `docs/testing.md`.
- Negative / accepted costs: the route parser depends on the registration
  style (`handle("METHOD "+base+"/path", authz.X, ...)`); a different style
  fails the OpenAPI comparison loudly rather than silently. The Stack job
  runs a few minutes longer.
- Follow-ups: the Open and Partial threats (#10 signed desired state, MFA,
  an XSS Playwright fixture, a tunnel-spoofing test, a 5× telemetry flood,
  Actions pinned by SHA); Python and dashboard coverage.
