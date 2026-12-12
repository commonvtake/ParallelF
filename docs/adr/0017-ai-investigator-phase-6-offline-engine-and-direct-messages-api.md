# ADR-0017: AI Investigator Phase 6: two engines behind one tool layer, the Messages API over HTTP, approval with the analyst's token

- Status: Accepted
- Date: 2026-12-12

## Context
The [AI design](../architecture/subsystems/ai.md) and [ADR-0010](0010-read-only-ai-with-citation-validation.md) call for a read-only investigator. It must reach telemetry only through bounded tools, cite evidence for every claim, pass a deterministic validator, and attach a report to an incident only after an analyst approves it. ParallelF must also work, and be tested, without a model-provider key: CI has none, and a portfolio installation should not need a paid account to show the feature.

## Decision
1. **One tool layer, two engines.** The tool layer is the security boundary: six parameterised GET-only tools, Pydantic-validated arguments, time windows, row limits, field allowlists and sanitised text. Behind it, either the **Claude engine** (when `PF_ANTHROPIC_API_KEY` is set) chooses the tools, or the **offline investigator** walks a fixed plan and writes its report from what it retrieved. Both are recorded in the same step log and checked by the same validator. The offline report says it used no language model.
2. **The Messages API is called directly with httpx**, not through an SDK. The surface needed is small: tool use, prompt caching on the system prompt and tool definitions, usage counts, and retry on 429/529/5xx. One HTTP client keeps the dependency list and the test doubles simple. Tool results go back wrapped as `<untrusted-tool-output>`.
3. **pf-aid's identity only reads.** It uses the client-credentials client `parallelf-aid`, whose role `ai-service` has `core.projects.read`, `cloud.resources.read` and `network.resources.read`. A Go test asserts that this role grants nothing but `*.read`. VPN attribution comes from NetGuard's attribution records, so the investigator needs no VPN permission at all.
4. **Approval writes with the analyst's own token.** pf-aid forwards the approving analyst's bearer token to NetGuard to add the report summary to the incident's timeline. NetGuard checks `network.alerts.triage` itself. If NetGuard refuses, the report stays unapproved.
5. **Budgets**: per investigation (tool calls, wall clock, input and output tokens) and a daily model-token budget. Each investigation records the bytes sent to the provider. Prices are not hard-coded.

## Alternatives considered
- Claude only: the feature would not exist without a key, and CI could not exercise the whole path.
- The Anthropic Python SDK: convenient, but it adds a dependency for four request fields and complicates the deterministic test transport.
- Giving pf-aid triage permission to write the approval: simpler, but the service account would then be able to write, which is the property the design rules out.

## Consequences
- Positive: every installation can investigate; CI runs a real investigation of a real port-scan incident; prompt injection can at worst produce a wrong report, which the validator and the analyst catch.
- Negative: the offline investigator is shallow (fixed plan, templated text); Claude runs are not exercised against the live API in CI; investigations run in-process (one replica).
- Revisit when: there is an event backbone (run investigations as jobs), an evaluation corpus is recorded from real incidents, or pseudonymisation of user names before data leaves the platform is required.
