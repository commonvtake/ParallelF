# ADR-0016: Security Lab Phase 5: pf-labd in Go, isolation proven from NetGuard telemetry, a least-privilege service account

- Status: Accepted
- Date: 2026-12-11

## Context
The [Security Lab design](../architecture/subsystems/security-lab.md) has a Python `pf-labd`, a `svc:labd` service account, lab networks with no route out, artifacts delivered as a read-only ISO, and a Unity game ("ParallelF Arena") as the first target. Phases 2–4 already provide Cloud lab networks (deny-all nftables), the NetGuard sensor on every `pfbr-*` bridge and the `ng.lab_egress_attempt` detector. [The rules of engagement](../security/rules-of-engagement.md) limit the lab to programs written for it and to the user's own game, and say exploit-checks prove a condition and are never weaponised.

## Decision
1. **`pf-labd` is Go**, built and tested like the other services (shared `pkg/` auth, audit, outbox and problem handling; one image; `golangci-lint`; store tests against PostgreSQL). Nothing it does in Phase 5 needs the Python analysis libraries; the C targets are analysed by compilers and sanitizers, not by pf-labd.
2. **An environment is READY only after its isolation is observed, not assumed.** Its probe VM boots with a script that routes through an unused address of its lab network and tries ICMP, TCP and UDP to the internet and to the VPN gateway. pf-labd asks NetGuard which of those flows the sensor saw and whether any got a reply. Every attempt must be seen with zero packets back; an unseen attempt fails closed after a timeout, a reply is a breach. The probe's own `ng.lab_egress_attempt` alerts (now critical) are closed with the reason "isolation self-test". No environment starts while no sensor is healthy.
3. **pf-labd acts through the Cloud API with its own identity**: a Keycloak client-credentials client `parallelf-labd` whose role `lab-service` has `cloud.lab.provision`. With only that permission, Cloud lets it create and delete lab networks and the workloads on them, and nothing else (403). Lab workloads also carry a Cloud lifetime of at most 24 h, so they end even if pf-labd is down.
4. **Educational targets run in a container with no network.** Five small C programs, each with a vulnerable and a fixed version, a trigger and a benign input, built four ways (no mitigations, distro defaults, hardened, ASan) by `make lab-targets`; the result is a mitigation matrix. pf-labd lists the targets and pins each experiment to the SHA-256 of the sources it was about.
5. **Research is a record**: experiments state hypothesis and method first; findings move open → mitigated (with the mitigation) → verified (with how), every change in a hash-chained audit log and on the outbox.

## Alternatives considered
- Python/FastAPI per the design: a second toolchain and auth stack for a service that orchestrates HTTP calls; worth it when binary-analysis tooling joins.
- Trusting the nftables ruleset as proof: it is what blocks traffic, but a check that only reads configuration cannot catch a mistake in it; observation from an independent sensor can.
- Giving pf-labd the full Cloud permissions: simpler, but a compromised lab service could then create NAT networks.

## Consequences
- Positive: isolation is a tested property with evidence, on every environment; least privilege is enforced by Cloud, not by pf-labd's goodwill; the target matrix runs in CI.
- Negative: one profile (`isolated-vm`); artifacts are not delivered into environments yet (no ISO); verification depends on the sensor seeing the lab bridge.
- Deferred: "ParallelF Arena" (the Unity game and its server-authority tests), the ISO ingress path, multi-VM profiles. Revisit when the game's dedicated server exists.
