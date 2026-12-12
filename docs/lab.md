# ParallelF Security Lab

The Security Lab is where defensive security research happens on ParallelF, kept away from everything else. It has two halves:

- **Educational targets**: five small C programs written for this lab. Each comes as a vulnerable and a fixed version, with a trigger input, a benign input and a check that proves the difference. `make lab-targets` builds them four ways in a container with no network and writes a mitigation matrix.
- **Lab environments**: disposable VMs on Cloud lab networks with no route out. An environment is READY only after its isolation has been **observed**: its probe VM tries to reach the internet and the VPN, and the NetGuard sensor must see every attempt and no reply.

Experiments and findings are recorded against both. Each experiment states its hypothesis and method before the work. Each finding moves open → mitigated → verified, and every change is in a hash-chained audit log.

The [rules of engagement](security/rules-of-engagement.md) apply to everything here. Targets are programs written for this lab (and later the user's own game). Exploit-checks prove that a condition exists and are never weaponised payloads. Nothing is aimed at third-party software or networks.

The design is in [architecture/subsystems/security-lab.md](architecture/subsystems/security-lab.md). Where this phase differs, see [ADR-0016](adr/0016-security-lab-phase-5-go-labd-and-telemetry-proven-isolation.md).

## What runs

```mermaid
flowchart LR
    U["Browser"] --> GW["pf-gateway"] -- "/api/v1/lab" --> L["pf-labd<br/>Go, :9005"]
    L -- "client credentials<br/>parallelf-labd (lab-service)" --> K["Keycloak"]
    L -- "lab networks and VMs only" --> C["pf-cloudd"]
    L -- "sensors, flows, alerts" --> N["pf-netguardd"]
    L --> P[("PostgreSQL<br/>schema lab")]
    subgraph Host["Compute host"]
        VM["probe VM"] --- BR["pfbr-* (lab: no address, deny-all)"]
        BR --> S["Suricata<br/>(pf-ng-sensor)"]
    end
    C --> Host
    S --> N
```

| Component | Where | What it does |
|---|---|---|
| `pf-labd` | Compose service `lab` | Environments and their lifecycle, isolation verification, target catalogue, experiments, findings, audit, outbox events |
| `lab/targets/` | `make lab-targets` (Docker, `--network none`) | The educational targets, their exploit-checks and the mitigation matrix |

## Quick start

The lab needs the Cloud compute host and the NetGuard sensor ([Cloud guide](cloud.md), [NetGuard guide](netguard.md)):

```sh
make up
make cloud-host-setup && make agent-install
make ng-sensor-setup && make ng-sensor-install
make lab-targets   # mitigation matrix and exploit-checks, no network
make verify-lab    # an environment from request to READY, a finding, teardown
```

This is `make verify-lab` in CI (run 48914936288, commit 82afdbd):

```text
Prerequisites
  PASS  a NetGuard sensor is reporting: lab environments may start
  PASS  5 educational targets in the catalogue, each pinned by the SHA-256 of its sources
Environment
           0.1s  REQUESTED:
          10.2s  PROVISIONING: probe VM vl040288-probe admitted at 10.66.0.2
          20.3s  VERIFYING: probe VM running; waiting for the sensor to observe its attempts
          86.2s  READY: isolation verified: the sensor observed all 4 probes and no reply
  PASS  READY after 86s via REQUESTED → PROVISIONING → VERIFYING → READY
Isolation
  PASS  icmp 1.1.1.1: observed 2 attempts, no reply
  PASS  tcp 1.1.1.1:443: observed 2 attempts, no reply
  PASS  udp 8.8.8.8:53: observed 1 attempts, no reply
  PASS  tcp 10.255.0.1:8000: observed 1 attempts, no reply
  PASS  network 10.66.0.0/24 is a lab network; the VM ends by 2026-12-12T02:31:27.418069Z even without pf-labd
  PASS  bridge pfbr-ef6f3151 has no host address
  PASS  the probe VM finished all its rounds (marker on its console 6s later)
  PASS  NetGuard raised 6 critical lab-egress alerts; pf-labd closed each as the isolation self-test
Research record
  PASS  experiment concluded; finding CWE-121 open → mitigated → verified, pinned to 61b2a55cd1c1…
Teardown
           0.1s  DESTROYING: destroy requested by owner
          15.3s  DESTROYED: workloads and lab network removed
  PASS  DESTROYED after 15s: VM and lab network removed
Audit
  PASS  audit chain of 11 entries verifies

14 passed, 0 failed
```

In the dashboard, **Security Lab** lists environments with their isolation verdicts. Each environment's page shows every attempt the sensor saw. The other tabs hold experiments and findings, the targets with their source digests, and the audit trail.

## Using it

| Action | API | Permission |
|---|---|---|
| List targets, environments, experiments, findings | `GET /api/v1/lab/...` | `lab.resources.read` (every role) |
| Start or destroy an environment | `POST /environments`, `DELETE /environments/{id}?confirm=<name>` | `lab.environments.manage` |
| Record experiments and findings, move findings forward | `POST /experiments`, `POST /experiments/{id}/findings`, `PATCH /findings/{id}` | `lab.findings.manage` |
| Read and verify the audit chain | `GET /audit`, `GET /audit/verify` | `lab.audit.read` |

`owner`, `admin` and `lab-researcher` have the manage permissions; `viewer` reads. Destroying needs the environment's name as `confirm`, otherwise the answer is 428. Starting an environment while no sensor is healthy is refused with 409 `lab-sensor-unhealthy`.

### Permissions of pf-labd itself

pf-labd has no host access. It acts through the Cloud API with its own identity: the Keycloak client `parallelf-labd` (client-credentials grant), whose service-account user has the realm role `lab-service`:

| Permission | Why |
|---|---|
| `cloud.lab.provision` | Create and delete **lab** networks and the workloads on them. Cloud answers 403 for anything else (a NAT network, a workload on a non-lab network) |
| `cloud.resources.read`, `core.projects.read` | Read what it created |
| `network.resources.read`, `network.alerts.triage` | Read sensor health and flows; close the probe's own alerts |

The integration tests check this boundary with a real token: a NAT network is refused and a lab network is allowed. Lab workloads also carry a Cloud lifetime (at most 24 h). Cloud deletes them when it ends, even if pf-labd is down.

## Concepts

### Environment lifecycle

```mermaid
stateDiagram-v2
    [*] --> REQUESTED
    REQUESTED --> PROVISIONING: lab network + probe VM
    PROVISIONING --> VERIFYING: VM running
    VERIFYING --> READY: every attempt seen, no reply
    VERIFYING --> DESTROYING: reply (breach) or unseen attempt (timeout)
    READY --> DESTROYING: TTL, destroy request, VM lost
    DESTROYING --> DESTROYED
    DESTROYING --> FAILED: it ended because of a failure
```

The controller is level-triggered. Each pass reads every active environment and takes its next step. Resources created while a destroy request races in are still recorded, and then removed.

### How isolation is proven

1. pf-labd takes the first free `/24` of `PF_LAB_CIDR_POOL` and creates a Cloud **lab** network there. Cloud gives it no host address and a deny-all nftables chain.
2. The probe VM boots with a script that adds a static neighbour entry for an **unused** address of that network and routes through it. Every packet has to leave the VM onto the bridge, where the sensor sees it. The script then tries each probe (`PF_LAB_PROBES`; by default ICMP and TCP 443 to 1.1.1.1, DNS to 8.8.8.8, and TCP 8000 to the VPN gateway) three times.
3. pf-labd reads the VM's flows from NetGuard. A probe passes when its flow was observed with `pkts_toclient = 0`. Any reply is a **breach**: the environment is destroyed and ends FAILED. A probe still unobserved after `PF_LAB_VERIFY_TIMEOUT` **fails closed**, because monitoring that cannot see the attempt cannot be trusted either.
4. The attempts raise `ng.lab_egress_attempt` alerts (severity critical). pf-labd closes those it expects, with the reason "isolation self-test of lab environment <name>", up to three minutes after the verdict. Any later egress attempt stays open for an analyst.

### Targets and the mitigation matrix

| Target | Weakness | Exploit-check proves |
|---|---|---|
| `vt-01-stack` | CWE-121 stack overflow in a config-record parser | the over-long value is detected (FORTIFY or ASan); the fixed build rejects it |
| `vt-02-fmt` | CWE-134 format string in an audit log | conversion specifiers are interpreted (memory disclosed); the fixed build prints them literally |
| `vt-03-intovf` | CWE-190 → CWE-122 integer overflow to an undersized allocation in a sprite-table loader | the heap overflow is detected; the fixed build rejects the table |
| `vt-04-uaf` | CWE-416 use after free in a toy session manager | only ASan sees it; the fixed build reports the closed session |
| `vt-05-proto` | CWE-306, CWE-770, CWE-787 in a toy game-lobby service | an unbounded length field overflows a frame buffer; a non-admin kick succeeds; the fixed build refuses both; libFuzzer finds the crash only in the vulnerable build |

Each target is built without mitigations, with the distribution's defaults, hardened (`-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, PIE, full RELRO, `-Werror=format-security`), and with AddressSanitizer and UBSan. The CI job *Lab targets* prints the resulting matrix and attaches it to the run. From run 48916653311:

| Target | no mitigations | distro defaults | hardened | ASan + UBSan | fixed build |
|---|---|---|---|---|---|
| `vt-01-stack` | no visible effect (exit 0) | stopped by FORTIFY_SOURCE | stopped by FORTIFY_SOURCE | detected by sanitizer | safe |
| `vt-02-fmt` | no visible effect (exit 0) | no visible effect (exit 0) | rejected at compile time | not detected (no sanitizer covers format strings) | safe |
| `vt-03-intovf` | no visible effect (exit 0) | stopped by FORTIFY_SOURCE | stopped by FORTIFY_SOURCE | detected by sanitizer | safe |
| `vt-04-uaf` | no visible effect (exit 0) | no visible effect (exit 0) | no visible effect (exit 0) | detected by sanitizer | safe |
| `vt-05-proto` | crashed (signal 11) | stopped by FORTIFY_SOURCE | stopped by FORTIFY_SOURCE | detected by sanitizer | safe |

The interesting rows are the gaps: a use after free goes unnoticed without a sanitizer, a format string slips past every runtime check and is stopped only by a compiler warning made an error, and an unprotected build often *looks* fine. That last point is why the exploit-checks inspect behaviour (output, exit status, sanitizer reports) instead of waiting for a crash. The exploit-checks passed 25 of 25 in that run. pf-labd pins each experiment to the SHA-256 of the target's sources at the time.

## Security notes

- Lab networks have no host address, no DHCP, no NAT and a deny-all forward chain. The verdict comes from an independent sensor, not from reading that configuration back.
- Targets are compiled and run only in a container with `--network none`, a read-only root, all capabilities dropped and `no-new-privileges`. The TCP mode of `vt-05` binds 127.0.0.1 inside that container.
- `PF_LABD_CLIENT_SECRET` is generated by `make init`, given to Keycloak and pf-labd, and logged by neither.
- Destroying an environment needs confirmation. Its VM also has a Cloud-side lifetime as a backstop.

## Configuration

| Variable (pf-labd) | Default | Meaning |
|---|---|---|
| `PF_LAB_TOKEN_URL` | required | Keycloak token endpoint for the client-credentials grant |
| `PF_LAB_CLIENT_ID` | `parallelf-labd` | pf-labd's client |
| `PF_LAB_CLIENT_SECRET` | required (≥16 characters) | Its secret (`PF_LABD_CLIENT_SECRET` in `.env`) |
| `PF_LAB_CLOUD_URL`, `PF_LAB_NETGUARD_URL` | required | The Cloud and NetGuard services |
| `PF_LAB_TARGETS_DIR` | `/lab/targets` | The target catalogue (mounted read-only) |
| `PF_LAB_CIDR_POOL` | `10.66.0.0/16` | Lab networks are `/24`s of this private range |
| `PF_LAB_PROBES` | `1.1.1.1/icmp,1.1.1.1:443/tcp,8.8.8.8:53/udp,10.255.0.1:8000/tcp` | The egress attempts every environment must fail |
| `PF_LAB_TEMPLATE` | `ubuntu-24.04` | The probe VM's image |
| `PF_LAB_PROVISION_TIMEOUT` | 15m | Longest wait for the VM to run |
| `PF_LAB_VERIFY_TIMEOUT` | 6m | Longest wait for the sensor to observe every probe |

## Tests

| Suite | Command | Covers |
|---|---|---|
| Targets | `make lab-targets` | every exploit-check against the vulnerable and fixed builds, the benign inputs, libFuzzer on `vt-05`, the mitigation matrix |
| Go unit | `make test-go` | probe parsing and script generation, the isolation verdict (pass, breach, unobserved), the lifecycle with fakes (happy path, breach, fail closed, no sensor, destroy races, the self-test window), target loading and digests, input validation, API permissions, confirmation and the sensor gate; Cloud's lab-only boundary |
| Store | `make test-go-db` | environments and stale transitions, unique live names and CIDRs, experiments and findings, audit chain |
| Walk-through | `make verify-lab` | the quick start above |
| Integration | `make test-integration` | contract and permissions, input validation, the service account's boundary, the research record with its audit trail, destroying an environment while it provisions |
| End to end | `make test-e2e` | an environment's isolation proof, recording an experiment and carrying a finding to verified, the viewer's read-only view |
