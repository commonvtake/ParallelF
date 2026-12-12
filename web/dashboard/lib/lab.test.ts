import { describe, expect, it } from "vitest";

import {
  ENVIRONMENT_NAME,
  environmentTone,
  findingTone,
  formatTTL,
  inFlight,
  isolationTone,
  nextFindingStatus,
  shortDigest,
} from "./lab";

describe("lab helpers", () => {
  it("refreshes only while an environment is changing", () => {
    expect(inFlight("PROVISIONING")).toBe(true);
    expect(inFlight("VERIFYING")).toBe(true);
    expect(inFlight("DESTROYING")).toBe(true);
    expect(inFlight("READY")).toBe(false);
    expect(inFlight("FAILED")).toBe(false);
  });

  it("colours states, isolation and findings", () => {
    expect(environmentTone("READY")).toBe("ok");
    expect(environmentTone("FAILED")).toBe("down");
    expect(environmentTone("VERIFYING")).toBe("warn");
    expect(environmentTone("DESTROYED")).toBe("neutral");
    expect(isolationTone("passed")).toBe("ok");
    expect(isolationTone("failed")).toBe("down");
    expect(isolationTone("pending")).toBe("warn");
    expect(findingTone("verified")).toBe("ok");
    expect(findingTone("open")).toBe("warn");
  });

  it("moves findings forward only", () => {
    expect(nextFindingStatus("open")).toBe("mitigated");
    expect(nextFindingStatus("mitigated")).toBe("verified");
    expect(nextFindingStatus("verified")).toBeNull();
  });

  it("formats lifetimes and digests", () => {
    expect(formatTTL(14400)).toBe("4 h");
    expect(formatTTL(5400)).toBe("90 min");
    expect(formatTTL(120)).toBe("2 min");
    expect(shortDigest("a".repeat(64))).toBe("aaaaaaaaaaaa…");
    expect(shortDigest(undefined)).toBe("—");
  });

  it("validates names like the API", () => {
    expect(ENVIRONMENT_NAME.test("fuzz-01")).toBe(true);
    expect(ENVIRONMENT_NAME.test("ab")).toBe(false);
    expect(ENVIRONMENT_NAME.test("1lab")).toBe(false);
    expect(ENVIRONMENT_NAME.test("lab-")).toBe(false);
    expect(ENVIRONMENT_NAME.test("Lab")).toBe(false);
  });
});
