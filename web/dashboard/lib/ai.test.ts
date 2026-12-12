import { describe, expect, it } from "vitest";

import {
  engineLabel,
  evidenceHref,
  formatBytes,
  inProgress,
  investigationTone,
  statusLabel,
  subsystemHref,
  unverified,
} from "./ai";

describe("AI helpers", () => {
  it("colours and labels statuses", () => {
    expect(investigationTone("validated")).toBe("ok");
    expect(investigationTone("needs_review")).toBe("warn");
    expect(investigationTone("failed")).toBe("down");
    expect(investigationTone("budget_exceeded")).toBe("down");
    expect(investigationTone("running")).toBe("neutral");
    expect(statusLabel("needs_review")).toBe("Needs review");
    expect(inProgress("queued")).toBe(true);
    expect(inProgress("validated")).toBe(false);
  });

  it("names the engine", () => {
    expect(engineLabel({ engine: "offline", model: "" })).toContain("no language model");
    expect(engineLabel({ engine: "claude", model: "claude-x" })).toBe("Claude (claude-x)");
  });

  it("links evidence and subsystems to their pages", () => {
    expect(evidenceHref("alert:abc")).toBe("/network/alerts/abc");
    expect(evidenceHref("workload:w1")).toBe("/cloud/workloads/w1");
    expect(evidenceHref("event:42")).toBeUndefined();
    expect(evidenceHref("garbage")).toBeUndefined();
    expect(subsystemHref("lab")).toBe("/lab");
  });

  it("collects unverified claims and formats sizes", () => {
    expect(
      unverified({
        valid: false,
        status: "needs_review",
        claims: 2,
        cited: 2,
        problems: [],
        unverified_claims: ["c2"],
      }),
    ).toEqual(new Set(["c2"]));
    expect(unverified(undefined).size).toBe(0);
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(20480)).toBe("20.5 kB");
  });
});
