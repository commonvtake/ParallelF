# ADR-0015: NetGuard Phase 4: one Suricata sensor, HTTP batches, outbox attribution, Go detectors

- Status: Accepted
- Date: 2026-11-24

## Context
The [NetGuard design](../architecture/subsystems/netguard.md) has Zeek and Suricata on each sensor, a shipper publishing to NATS JetStream, a separate discovery agent, and Python detectors consuming the telemetry stream. As in Phases 2 and 3 ([ADR-0013](0013-cloud-phase-2-agent-protocol-and-runtimes.md), [ADR-0014](0014-vpn-phase-3-long-poll-and-cli-firewall.md)), NATS is not deployed yet, the host-side agent runs as root and should carry no third-party code, and the stack must fit a 16 GB workstation next to KVM guests.

## Decision
1. **Suricata only, supervised by the sensor.** `pf-ng-sensor` writes a complete Suricata configuration for exactly ParallelF's interfaces (`wg-pf0`, `pfbr-*`), validates it with `suricata -T` before every start, and restarts the engine when the interface set changes. The distribution's Suricata service is disabled, so nothing captures the host's uplink. Zeek is deferred: Suricata's EVE `flow`, `dns`, `http` and `tls` records cover what the Phase 4 detectors need, at a fraction of the memory.
2. **One sensor binary**: supervisor, EVE tailer (inode, offset and head fingerprint, so rotation and truncation neither lose nor repeat lines) and discovery runner. Batches go to `pf-netguardd` over HTTP every 2 s; the position is committed only after the server accepted the batch, and the server de-duplicates by the SHA-256 of each source line, which is also the event's provenance.
3. **Attribution from the outboxes.** Until the relay to JetStream exists, `pf-netguardd` reads `cloud.outbox` and `vpn.outbox` with read-only grants, decodes the protojson payloads field by field (no generated code of other services), and records which workload, VPN device or network gateway held an address from when to when. Rows are matched by id, so a row that commits out of `created_at` order is still applied, exactly once.
4. **Detectors in Go, inside `pf-netguardd`.** Pure functions over a batch plus inputs the store gathers (lab networks, known and attributed addresses, windowed scan counts, issued scopes). Findings fold into one live alert per dedupe key. Ingest serialises on an advisory lock, so the detection cursor never skips an event that commits late.
5. **Scopes are signed when issued and the key is pinned at registration.** The sensor learns the Ed25519 public key in its registration response and stores it with its credential; scopes signed with any other key are refused. Both sides enforce the same guards (private IPv4, at most /22, ICMP echo and TCP connect only, ≤100 probes/s, ≤32 ports), and the server also limits ranges to the VPN tunnel and live Cloud networks.

## Alternatives considered
- Zeek next to Suricata: richer protocol logs, but roughly doubles sensor memory and adds a second log format before any detector needs it.
- Python detectors (`pf-ng-detect`): planned with the event backbone; until there is a stream to consume, a second service would only poll the same table.
- Pinning the key at install time: stronger against a compromised control plane, but adds a manual step; registration over the loopback endpoint with the join token is the trust anchor the Cloud and VPN agents already use.

## Consequences
- Positive: real IDS alerts on real traffic in CI; tunnel and VM traffic attributed to users and workloads; evidence with recorded digests; no new infrastructure.
- Negative: no Zeek logs yet; one sensor host; outbox polling scans the outboxes on each poll (fine at this scale); detection runs in one replica.
- Revisit when: the event backbone lands (consume telemetry and domain events from JetStream, move detectors to `pf-ng-detect`), a second sensor host is added, or protocol detail beyond EVE is needed (add Zeek).
