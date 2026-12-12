// Helpers for the AI Investigator pages.

import type { BadgeTone } from "@/components/status-badge";
import type { AIInvestigation, AIReport, AIValidation } from "@/lib/api/types";

export function investigationTone(status: AIInvestigation["status"]): BadgeTone {
  if (status === "validated") return "ok";
  if (status === "failed" || status === "budget_exceeded") return "down";
  if (status === "needs_review") return "warn";
  return "neutral";
}

export function inProgress(status: AIInvestigation["status"]): boolean {
  return status === "queued" || status === "running";
}

const STATUS_LABELS: Record<AIInvestigation["status"], string> = {
  queued: "Queued",
  running: "Running",
  validated: "Validated",
  needs_review: "Needs review",
  budget_exceeded: "Budget exceeded",
  failed: "Failed",
};

export function statusLabel(status: AIInvestigation["status"]): string {
  return STATUS_LABELS[status] ?? status;
}

export function engineLabel(inv: Pick<AIInvestigation, "engine" | "model">): string {
  return inv.engine === "claude" ? `Claude (${inv.model})` : "Offline investigator (no language model)";
}

/** Claim IDs the validator could not verify. */
export function unverified(validation: AIValidation | undefined): Set<string> {
  return new Set(validation?.unverified_claims ?? []);
}

/** Where a recommended action is carried out in the dashboard. */
export function subsystemHref(subsystem: AIReport["recommended_actions"][number]["subsystem"]): string {
  return { vpn: "/vpn", cloud: "/cloud", netguard: "/network", lab: "/lab" }[subsystem];
}

/** "alert:<uuid>" → a dashboard link for the evidence, when there is a page for it. */
export function evidenceHref(id: string): string | undefined {
  const [kind, key] = [id.slice(0, id.indexOf(":")), id.slice(id.indexOf(":") + 1)];
  if (!key) return undefined;
  if (kind === "alert") return `/network/alerts/${key}`;
  if (kind === "incident") return `/network/incidents/${key}`;
  if (kind === "workload") return `/cloud/workloads/${key}`;
  if (kind === "asset") return "/network/assets";
  return undefined;
}

/** "1.2 kB" for the data-sent figure. */
export function formatBytes(n: number): string {
  if (n < 1000) return `${n} B`;
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)} kB`;
  return `${(n / 1_000_000).toFixed(1)} MB`;
}
