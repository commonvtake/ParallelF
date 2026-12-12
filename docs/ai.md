# ParallelF AI Investigator

The AI Investigator reads an incident's alerts and telemetry and writes a report. Every claim in the report cites the evidence it rests on, and a deterministic validator checks those citations before anyone sees the report as validated. An analyst then approves it onto the incident.

It is **read-only by construction**. The investigator can call six bounded GET queries, and nothing else, as a service account whose role grants only `*.read` permissions. That holds even if text in the telemetry manipulates the model: the worst outcome is a wrong report, and the validator and the analyst exist to catch that.

The design is in [architecture/subsystems/ai.md](architecture/subsystems/ai.md). Where this phase differs, see [ADR-0017](adr/0017-ai-investigator-phase-6-offline-engine-and-direct-messages-api.md).

## What runs

```mermaid
flowchart LR
    U["Analyst: Investigate with AI"] --> GW["pf-gateway"] -- "/api/v1/ai" --> A["pf-aid<br/>Python / FastAPI"]
    subgraph A2["pf-aid"]
        E["engine<br/>Claude or offline"] --> T["tool layer<br/>6 read-only queries"]
        E --> V["citation validator"]
    end
    A --- A2
    T -- "parallelf-aid token<br/>(ai-service: *.read)" --> NG["pf-netguardd"]
    T -- "workloads" --> CL["pf-cloudd"]
    E -. "only with PF_ANTHROPIC_API_KEY" .-> M["Claude API"]
    A --> P[("PostgreSQL<br/>schema ai")]
    A -- "approval: the analyst's own token" --> NG
```

| Piece | What it does |
|---|---|
| Tool layer | `get_incident`, `get_alert`, `list_alerts` (by IP, ≤7 days), `query_events` (by IP, ≤24 h, ≤200 rows), `get_asset`, `get_workload`. Arguments are validated before any request. Outputs keep allowlisted fields only, with no owner subjects, boot scripts or keys. Control characters are stripped and long strings truncated. Each record gets an evidence ID such as `alert:<uuid>`, `event:<id>`, `asset:<ip>` or `workload:<uuid>` |
| Engines | **Claude** (when `PF_ANTHROPIC_API_KEY` is set): the model picks tools through the Messages API, with prompt caching and tool results wrapped as `<untrusted-tool-output>`. **Offline investigator** (otherwise): a fixed plan over the same tools, with a report built only from retrieved records. Its reports say no language model was used |
| Citation validator | A report is `validated` only if every cited ID was returned by a tool in this investigation, every IP, port or asset a claim names is in a cited record, every timeline time is within 60 s of a cited record's time, and every claim cites something. Otherwise it is `needs_review`, with each problem listed and the unverified claims marked |
| Step log | Every tool call with its arguments, the SHA-256 of its output and the evidence IDs it returned. For Claude, every model turn with its tokens and the bytes sent to the provider |
| Approval | Adds the report's summary to the incident's timeline **with the approving analyst's token**, so NetGuard checks `network.alerts.triage` itself. Only `validated` reports can be approved, and only once |

## Quick start

Investigations need incidents. `make verify-netguard` leaves one with a real port scan from a VPN device:

```sh
make up
make vpn-gateway-setup && make wg-agent-install
make ng-sensor-setup && make ng-sensor-install
make verify-netguard
make verify-ai        # investigate that incident, check the citations, approve
```

To investigate with Claude instead of the offline investigator, put an API key in `.env` and restart pf-aid. Set a spend limit for the key in the Anthropic console.

```sh
PF_ANTHROPIC_API_KEY=sk-ant-...
PF_AI_MODEL=claude-sonnet-5-5
docker compose --env-file .env -f deploy/compose/compose.yaml up -d ai
```

This is `make verify-ai` in CI (run 48921625643, commit 9391768), with the offline investigator:

```text
Prerequisites
  PASS  pf-aid answers; Read-only, evidence-cited investigation of an incident, by the offline investigator (no model provider).
  PASS  incident "Scan from VPN device ng-44112" with 2 alerts
Investigation
  PASS  validated after 1.0s: 7 claims, 27 citations, 0 validation problems
  PASS  5 read-only tool calls (get_incident, get_alert, get_asset, query_events), each output's sha256 recorded
  PASS  every alert cited; the scan is attributed to device:01a2682d-0d30-71d8-836c-7276c21b7a8c
  PASS  severity high, confidence medium, 2 hypotheses, 2 actions for a human
Read-only identity
  PASS  pf-aid's service account reads the incident (200) and is refused every write (403)
Approval
  PASS  approved by owner; the summary is on the incident's timeline; a second approval is refused
Audit
  PASS  audit chain of 3 entries verifies

9 passed, 0 failed
```

In the dashboard, open an incident under **Network Monitoring** and choose **Investigate with AI**. The investigation page shows the report with each claim marked verified or unverified, its evidence linked to the alert, workload or asset pages, the validator's verdict, every step, and the data sent to the model provider. Analysts approve validated reports there.

## Permissions

| Permission | Roles | Allows |
|---|---|---|
| `ai.investigations.read` | every human role | list and read investigations |
| `ai.investigations.run` | owner, admin, analyst | start an investigation |
| `ai.reports.approve` | owner, admin, analyst | approve a validated report (NetGuard also requires `network.alerts.triage`) |
| `ai.audit.read` | owner, admin, analyst | read and verify the audit chain |

pf-aid's own identity is the Keycloak client `parallelf-aid` (client-credentials grant), whose role `ai-service` holds `core.projects.read`, `cloud.resources.read` and `network.resources.read`. A Go test asserts that `ai-service` grants nothing except `*.read`. `make verify-ai` and the integration tests show its token being refused every write.

## Prompt injection and data handling

| Risk | Control |
|---|---|
| Instructions hidden in telemetry (DNS names, user agents, titles) | Structural: there are no write or egress tools, and arguments are validated. Tool results are delimited as untrusted data, and the system prompt says not to follow them. The unit tests feed an injected DNS name through both engines and check that it ends up as data and no unknown tool runs |
| Invented evidence | The validator rejects any ID not returned in this investigation (tested with a scripted model that cites a made-up alert) |
| Output-borne exfiltration | The dashboard renders report text as plain text: no Markdown, no images, no HTML |
| Data sent to a third party | Only allowlisted fields. Owner subjects, keys, boot scripts and environment variables are unreachable. Bytes sent are recorded per step and per investigation. The offline investigator sends nothing |
| Over-trust | Reports are labelled "AI-generated: analyst review required"; approval is an explicit, audited action |
| Cost | Per investigation: 15 tool calls, 120 s, 200k input and 20k output tokens. Per UTC day: 2M model tokens (answers 429 when used up). All configurable |

## Configuration

| Variable (pf-aid) | Default | Meaning |
|---|---|---|
| `PF_DATABASE_URL` | required | Schema `ai`, as runtime role `pf_ai` |
| `PF_TOKEN_URL`, `PF_CLIENT_ID`, `PF_CLIENT_SECRET` | `parallelf-aid` | Client-credentials grant (`PF_AID_CLIENT_SECRET` in `.env`) |
| `PF_NETGUARD_URL`, `PF_CLOUD_URL` | required | The only services the tools read |
| `PF_ANTHROPIC_API_KEY` | empty | Enables the Claude engine |
| `PF_AI_MODEL` | `claude-sonnet-5-5` | The model the Claude engine uses |
| `PF_MAX_TOOL_CALLS`, `PF_MAX_SECONDS` | 15, 120 | Per-investigation limits |
| `PF_MAX_INPUT_TOKENS`, `PF_MAX_OUTPUT_TOKENS` | 200000, 20000 | Per-investigation token limits |
| `PF_DAILY_TOKEN_BUDGET` | 2000000 | Model tokens per UTC day; 0 for no limit |
| `PF_PERMISSIONS_FILE` | `/app/permissions.json` | The shared role model (copied from `pkg/authz` into the image) |

## Tests

| Suite | Command | Covers |
|---|---|---|
| Python unit | `make test-python` | the validator's four rules; tool argument validation, windows, allowlists and sanitising; the offline investigator end to end (validated, budget exceeded, unknown incident, injected DNS name); the Claude engine with a scripted transport (retry, tool loop, unknown tool, schema errors returned to the model, invented evidence → needs_review, provider errors); the API (permissions, approval with the analyst's token, refused notes, double approval) |
| Walk-through | `make verify-ai` | the quick start above |
| Integration | `make test-integration` | contract, permissions and input validation, an investigation validated and approved onto its incident, the audit trail, the service account's read-only boundary, and runtime-role privileges (no rewriting history, no other schemas) |
| End to end | `make test-e2e` | investigate from an incident page, review the validated report, approve it and see it on the incident; the viewer's read-only view |
