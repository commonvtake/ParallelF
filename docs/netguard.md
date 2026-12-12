# ParallelF NetGuard

NetGuard watches the networks ParallelF owns — the VPN tunnel and the Cloud bridges — and turns what it sees into alerts, incidents and evidence. It uses **Suricata** for packet inspection and adds what Suricata cannot know: which Cloud workload or which user's VPN device an address belonged to at that moment.

The model in one paragraph: a **sensor** on the host runs Suricata on `wg-pf0` and every `pfbr-*` bridge, and nowhere else. It ships normalized events to **pf-netguardd**, which stores them idempotently, **attributes** each address from Cloud and VPN events, and runs **detectors**. Detections fold into **alerts** that analysts acknowledge, close or suppress, and group into **incidents** with a timeline and **append-only evidence** whose SHA-256 is recorded when it is added. Active discovery happens only inside a **signed scope**: an owner names ranges ParallelF owns, says who authorised it, and the sensor refuses anything outside guards no scope can lift.

The design is in [architecture/subsystems/netguard.md](architecture/subsystems/netguard.md); where this phase differs, see [ADR-0015](adr/0015-netguard-phase-4-suricata-sensor-and-outbox-attribution.md).

## What runs

```mermaid
flowchart LR
    subgraph Host["Host carrying ParallelF's networks"]
        W["wg-pf0"] --> S["Suricata<br/>(AF_PACKET, EVE JSON)"]
        B["pfbr-* bridges"] --> S
        S --> N["pf-ng-sensor<br/>(root, systemd)"]
    end
    N -- "POST /agent/v1/ingest every 2 s<br/>127.0.0.1:9104" --> G["pf-netguardd"]
    G -- "read-only" --> O[("cloud.outbox<br/>vpn.outbox")]
    G --> P[("PostgreSQL<br/>schema netguard")]
    U["Browser"] --> GW["pf-gateway"] -- "/api/v1/network" --> G
```

| Component | Where | What it does |
|---|---|---|
| `pf-ng-sensor` | The host, as root (`make ng-sensor-install`) | Writes and tests Suricata's configuration, restarts it when interfaces appear or go, tails `eve.json` (rotation- and truncation-aware), ships batches, runs signed discovery scopes |
| `pf-netguardd` | Compose service `netguard` | Ingest, attribution, detection, alerts, incidents, evidence, scopes, audit, outbox events |

## Quick start

```sh
make up                 # the stack, including pf-netguardd
make vpn-gateway-setup  # once, if the VPN gateway is not set up yet
make wg-agent-install
make ng-sensor-setup    # once: Suricata and ping; disables the distro's own Suricata service (sudo)
make ng-sensor-install  # the sensor under systemd (sudo)
make verify-netguard    # canaries, DNS anomaly, port scan, attribution, triage, evidence, scope
```

`make verify-netguard` enrols a VPN device in a network namespace and, over the tunnel only, sends an HTTP request and a DNS query that match ParallelF's two **canary signatures**, DNS queries shaped like tunnelling, and connection attempts to 25 closed ports of the gateway. It then follows the alerts through attribution, triage, an incident with evidence and a signed discovery scope against that device.

This is its output from CI run 48905243665 on a GitHub runner (Suricata 8.0.3 from Ubuntu's archive):

```
Sensor
  PASS  sensor runnervm5g69j reports with Suricata version 8.0.3 on pfbr-18989f88, wg-pf0
Device
  PASS  device ng-35250 at 10.255.0.10 is active on the tunnel
Detections
  PASS  IDS: HTTP canary signature 9100001 raised 'PARALLELF canary: IDS self-test URI' (0.1s)
  PASS  IDS: DNS canary signature 9100002 raised (0.1s)
  PASS  DNS anomaly: DNS queries for parallelf.test look like tunnelling or exfiltration — a label looks random (3.8 bits per character)
  PASS  port scan: Port scan: 10.255.0.10 reached 23 ports on 10.255.0.1 within 1m0s (10.5s)
Attribution
  PASS  the scan is attributed to VPN device owner/ng-35250 (owner 03d1337b-6f0a-4fca-af2f-91b36f1d2199)
  PASS  an enrolled device is not reported as unknown
  PASS  the alert links 23 flow records (community ids, raw-line digests)
Triage
  PASS  incident with 2 alerts, evidence sha256 ed1f0e575a77a2b4… verified, 6 timeline entries
Discovery scope
  PASS  a scope outside ParallelF's networks is refused
  PASS  signed scope verify-ng-35250 ran: 10.255.0.10 up, port 7777 open, 7778 closed (3.0s)
  PASS  scope revoked (confirmation required)
Audit
  PASS  audit chain of 7 entries verifies

14 passed, 0 failed
##[group]Run actions/setup-python@v6
with:
```

Then open <http://localhost:3000/network>.

## Using it

| Resource | Endpoints (under `/api/v1/network`) |
|---|---|
| Overview | `GET /overview` |
| Sensors | `GET /sensors`, `DELETE /sensors/{id}?confirm=<name>` (only when silent) |
| Telemetry | `GET /events?ip=&kind=&since=&before=&limit=`, `GET /events/{id}` |
| Assets | `GET /assets` |
| Alerts | `GET /alerts?status=&detector=&severity=&ip=`, `GET /alerts/{id}` (with its telemetry), `POST /alerts/{id}/status` |
| Incidents | `GET /incidents`, `POST /incidents`, `GET /incidents/{id}`, `PATCH /incidents/{id}`, `POST /incidents/{id}/evidence`, `GET /incidents/{id}/evidence/{eid}`, `GET /incidents/{id}/verify-evidence` |
| Scopes | `GET /scopes`, `POST /scopes`, `DELETE /scopes/{id}?confirm=<name>` (revoke) |
| Audit | `GET /audit`, `GET /audit/verify` |

### Permissions

| Permission | Roles | Allows |
|---|---|---|
| `network.resources.read` | every role | sensors, telemetry, assets, alerts, incidents, scopes |
| `network.alerts.triage` | owner, admin, analyst | acknowledge, close, suppress alerts; incidents and evidence |
| `network.scopes.manage` | owner, admin | issue and revoke discovery scopes |
| `network.sensors.manage` | owner, admin | remove a silent sensor |
| `network.audit.read` | owner, admin, analyst | read and verify the NetGuard audit trail |

## Concepts

### Where the sensor looks

Only `wg-pf0` (decrypted tunnel traffic) and the Cloud bridges `pfbr-*` (VM and container traffic, labs included). The generated configuration lists those interfaces by name, so the host's uplink is never captured; `make ng-sensor-setup` disables the distribution's Suricata service for the same reason. Suricata runs in `host-mode: sniffer-only` and never drops or alters traffic.

### Attribution

pf-netguardd reads the Cloud and VPN outboxes (read-only grants) and records who held an address, from when to when: a workload from `workload.created` until `workload.deleted`, a VPN device from `device.created` until it is revoked or expires, a network's gateway address while the network exists, and the platform's own addresses from `PF_NG_INFRA_ADDRESSES`. Every alert stores the attribution of both ends at the time it fired.

### Detectors

| Detector | Fires when | Severity |
|---|---|---|
| `suricata.passthrough` | any Suricata signature matches (ParallelF ships two canaries, sid 9100001 and 9100002; ET Open can be added with `PF_NGS_EXTRA_RULES`) | from the signature's priority |
| `ng.port_scan` | one source reaches ≥20 ports on one host, or one port on ≥20 hosts, within 60 s | high; info inside an authorised scope |
| `ng.new_device` | an address nobody attributed appears as a source on a monitored network | medium |
| `ng.lab_egress_attempt` | a lab-network workload tries to reach anything outside its lab network | critical |
| `ng.dns_anomaly` | a query name over 120 characters, a label over 50, or a random-looking label (≥24 characters, ≥3.8 bits of entropy per character) | medium |

Repeats fold into the live alert with the same dedupe key and increase its count.

### Alerts and incidents

An alert is `open`, `acknowledged`, `suppressed` (with a reason, for at most 30 days) or `closed`. An incident is `open`, `investigating` or `resolved`, and keeps a timeline of every change. Evidence is either captured by the server (an event or an alert, as stored at that moment) or supplied by an analyst (a note or a file up to 1 MiB). Its SHA-256 is recorded when it is added, a database trigger refuses every update and delete, and `verify-evidence` recomputes every digest. Downloads carry the digest in `X-Content-SHA256` and are served as attachments, never rendered.

### Discovery scopes

A scope names CIDRs, techniques (`icmp-echo`, `tcp-connect`), ports, a rate and a validity of up to 24 h, plus an authorization note. Issuing one needs `network.scopes.manage` and a recent sign-in, and its ranges must lie inside the VPN tunnel or a live Cloud network. pf-netguardd signs the scope with Ed25519; the sensor pinned the public key when it registered and refuses scopes that are unsigned, tampered with, expired or outside the guards: private IPv4 only, at most a /22, at most 8 CIDRs and 32 ports, at most 100 probes per second, ICMP echo and TCP connect only. There is no SYN scanning, fingerprinting or exploitation. A port scan inside an active scope is still recorded, as informational.

## Security notes

- The sensor endpoint listens on `127.0.0.1:9104`. A sensor registers once with `PF_NG_JOIN_TOKEN` and then uses its own 32-byte credential; the server stores only its SHA-256.
- All telemetry is treated as untrusted: each event is re-validated (kind, addresses, ports, timestamp window, field sizes) and invalid events are dropped and counted rather than failing the batch.
- The sensor's systemd unit keeps only `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_IPC_LOCK` and `CAP_SYS_NICE`, and a 1 GB memory limit.
- The scope-signing seed (`PF_NG_SCOPE_SIGNING_KEY`) is generated by `make init` and never leaves pf-netguardd.

## Configuration

| Variable (pf-netguardd) | Default | Meaning |
|---|---|---|
| `PF_NG_JOIN_TOKEN` | generated | Secret sensors present once to register |
| `PF_NG_SCOPE_SIGNING_KEY` | generated (32 bytes, base64) | Ed25519 seed scopes are signed with |
| `PF_NG_MONITORED_CIDRS` | `10.255.0.0/22` | Ranges owned besides Cloud networks (learned from events) |
| `PF_NG_INFRA_ADDRESSES` | `10.255.0.1=vpn-gateway` | The platform's own addresses |
| `PF_NG_EVENT_RETENTION` | 168h | Telemetry kept this long (alerts and evidence are kept) |
| `PF_NG_MAX_AUTH_AGE` | 15m | Sign-in freshness needed to issue a scope |
| `PF_NG_STEP_UP_EXEMPT_CLIENTS` | empty (local stack: `parallelf-dev-cli`) | Clients whose tokens skip the step-up check; development only |

| Variable (pf-ng-sensor) | Default | Meaning |
|---|---|---|
| `PF_NGS_NETGUARD_URL` | required | e.g. `http://localhost:9104` |
| `PF_NGS_JOIN_TOKEN` | | Needed only for the first registration |
| `PF_NGS_VPN_INTERFACE` | `wg-pf0` | The tunnel interface to watch |
| `PF_NGS_EXTRA_RULES` | empty | Extra rules file, e.g. ET Open from `suricata-update` |
| `PF_NGS_INTERVAL_SECONDS` | 2 | Delivery interval |
| `PF_NGS_MAX_EVE_MB` | 256 | `eve.json` is rotated beyond this |

## Tests

| Suite | Command | Covers |
|---|---|---|
| Go unit | `make test-go` | EVE normalization (with a fuzz test), tailer rotation and truncation, Suricata configuration rendering, scope signing, guards and once-only runs, every detector, attribution decoding, input sanitising, API permissions, step-up and confirmation |
| Store | `make test-go-db` | idempotent ingest, detection and folding, attribution from outbox rows (exactly once), triage, incidents, append-only evidence, scope issuing and revocation, informational scans inside a scope, audit chain |
| Walk-through | `make verify-netguard` | the quick start above |
| Integration | `make test-integration` | contract and permissions, incident and evidence lifecycle, privileges of the runtime role, outbox events, scopes; with `PF_REQUIRE_NETGUARD_SENSOR=1`, a sensor reporting on `wg-pf0` |
| End to end | `make test-e2e` | sensor state, an incident with evidence in the dashboard, scope refusal, the viewer's read-only view |
