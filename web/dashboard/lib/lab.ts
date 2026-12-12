// Helpers for the Security Lab pages.

import type { BadgeTone } from "@/components/status-badge";
import type { LabEnvironment, LabFinding } from "@/lib/api/types";

export const TECHNIQUES = [
  "static-analysis",
  "dynamic-analysis",
  "fuzzing",
  "sanitizer-run",
  "mitigation-test",
  "server-validation",
  "network-observation",
  "isolation-test",
] as const;

/** States that will change on their own: the page keeps refreshing. */
const IN_FLIGHT: ReadonlySet<LabEnvironment["state"]> = new Set([
  "REQUESTED",
  "PROVISIONING",
  "VERIFYING",
  "DESTROYING",
]);

export function inFlight(state: LabEnvironment["state"]): boolean {
  return IN_FLIGHT.has(state);
}

export function environmentTone(state: LabEnvironment["state"]): BadgeTone {
  if (state === "READY") return "ok";
  if (state === "FAILED") return "down";
  if (state === "DESTROYED") return "neutral";
  return "warn";
}

export function isolationTone(status: LabEnvironment["isolation"]["status"]): BadgeTone {
  return status === "passed" ? "ok" : status === "failed" ? "down" : "warn";
}

export function findingTone(status: LabFinding["status"]): BadgeTone {
  return status === "verified" ? "ok" : status === "mitigated" ? "neutral" : "warn";
}

/** The one forward step a finding can take, or null once verified. */
export function nextFindingStatus(status: LabFinding["status"]): "mitigated" | "verified" | null {
  return status === "open" ? "mitigated" : status === "mitigated" ? "verified" : null;
}

/** "4 h", "90 min", "2 min". */
export function formatTTL(seconds: number): string {
  if (seconds >= 3600 && seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.round(seconds / 60)} min`;
}

/** Lowercase label, 3–24 characters, starting with a letter; matches the API. */
export const ENVIRONMENT_NAME = /^[a-z][a-z0-9-]{1,22}[a-z0-9]$/;

/** "a1b2c3d4e5f6…" — enough of a digest to compare by eye. */
export function shortDigest(sha256: string | undefined): string {
  return sha256 ? `${sha256.slice(0, 12)}…` : "—";
}
