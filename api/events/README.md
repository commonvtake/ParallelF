# Event contracts

Event payloads are defined as Protobuf messages under [`api/proto`](../proto) and
versioned by package (`parallelf.<domain>.v1`). `buf lint` and `buf breaking`
run in CI, so a change that would break an existing consumer fails the build.

## Envelope

Events use the CloudEvents 1.0 attribute set. The payload is the Protobuf
message encoded as protojson (`content-type: application/json`).

| Attribute | Example | Notes |
|---|---|---|
| `ce-specversion` | `1.0` | |
| `ce-id` | `0193a7c2-5b1e-7c3a-9f10-2a4b6c8d0e1f` | UUIDv7, also the deduplication key |
| `ce-source` | `/parallelf/core/pf-core` | Producing service (`/parallelf/cloud/pf-cloudd` for cloud events) |
| `ce-type` | `parallelf.core.v1.ProjectCreated` | Fully qualified message name |
| `ce-time` | `2026-11-13T18:21:00Z` | RFC 3339, UTC |
| `ce-subject` | `project/0193a7c2-...` | Entity the event is about |
| `ce-pfschemaversion` | `1` | Incremented on additive payload changes |
| `ce-pfproject` | `0193a7c2-...` | Owning project, on events about project resources (networks, workloads) |
| `content-type` | `application/json` | protojson |

## Catalogue (v1)

| Type | Subject | Producer | Status |
|---|---|---|---|
| `parallelf.core.v1.ProjectCreated` | `pf.core.evt.project.created` | pf-core | Written to the outbox |
| `parallelf.core.v1.ProjectDeleted` | `pf.core.evt.project.deleted` | pf-core | Written to the outbox |
| `parallelf.cloud.v1.NodeRegistered` | `pf.cloud.evt.node.registered` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.NodeStatusChanged` | `pf.cloud.evt.node.status_changed` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.NetworkCreated` | `pf.cloud.evt.network.created` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.NetworkDeleted` | `pf.cloud.evt.network.deleted` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.WorkloadCreated` | `pf.cloud.evt.workload.created` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.WorkloadStateChanged` | `pf.cloud.evt.workload.state_changed` | pf-cloudd | Written to the outbox |
| `parallelf.cloud.v1.WorkloadDeleted` | `pf.cloud.evt.workload.deleted` | pf-cloudd | Written to the outbox |
| `parallelf.vpn.v1.GatewayRegistered` | `pf.vpn.evt.gateway.registered` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.GatewayStatusChanged` | `pf.vpn.evt.gateway.status_changed` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.DeviceCreated` | `pf.vpn.evt.device.created` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.DeviceStateChanged` | `pf.vpn.evt.device.state_changed` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.DeviceActivated` | `pf.vpn.evt.device.activated` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.DeviceDeactivated` | `pf.vpn.evt.device.deactivated` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.PeerConnectionChanged` | `pf.vpn.evt.peer.connection_changed` | pf-vpnd | Written to the outbox |
| `parallelf.vpn.v1.PolicyChanged` | `pf.vpn.evt.policy.changed` | pf-vpnd | Written to the outbox |
| `parallelf.netguard.v1.SensorRegistered` | `pf.netguard.evt.sensor.registered` | pf-netguardd | Written to the outbox |
| `parallelf.netguard.v1.AlertRaised` | `pf.netguard.evt.alert.raised` | pf-netguardd | Written to the outbox |
| `parallelf.netguard.v1.AlertStatusChanged` | `pf.netguard.evt.alert.status_changed` | pf-netguardd | Written to the outbox |
| `parallelf.netguard.v1.IncidentChanged` | `pf.netguard.evt.incident.changed` | pf-netguardd | Written to the outbox |
| `parallelf.netguard.v1.EvidenceAdded` | `pf.netguard.evt.evidence.added` | pf-netguardd | Written to the outbox |
| `parallelf.lab.v1.EnvironmentChanged` | `pf.lab.evt.environment.changed` | pf-labd | Written to the outbox |
| `parallelf.lab.v1.FindingChanged` | `pf.lab.evt.finding.changed` | pf-labd | Written to the outbox |
| `parallelf.netguard.v1.ScopeChanged` | `pf.netguard.evt.scope.changed` | pf-netguardd | Written to the outbox |

Cloud subjects are `node/<id>`, `network/<id>` and `workload/<id>`; VPN subjects are `gateway/<id>`, `device/<id>` and `policy/<id>`. `DeviceCreated` carries the tunnel address and owner, which NetGuard uses to attribute tunnel traffic to a user and device. NetGuard subjects are `sensor/<id>`, `alert/<id>`, `incident/<id>` (evidence events too) and `scope/<id>`. Until the relay exists, pf-netguardd reads `cloud.outbox` and `vpn.outbox` directly (read-only grants) to attribute traffic; it decodes the protojson payloads field by field and applies each row exactly once. Workload states and network kinds are carried as strings (the values in the OpenAPI contract), so adding a state is not a breaking change.

## Delivery

Producers write the event to their schema's `outbox` table in the same
database transaction as the state change (transactional outbox). In this
phase events stop there: the relay that publishes outbox rows to NATS
JetStream arrives with the event backbone milestone. Until then the outbox is
an append-only record that tests assert on.

## Compatibility rules

1. Never reuse or renumber a field. Removed fields are marked `reserved`.
2. New fields are optional and consumers ignore unknown fields.
3. A change in meaning needs a new message or a new package version (`v2`).
