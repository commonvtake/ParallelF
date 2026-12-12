// The Security Lab section, end to end. CI runs `make verify-lab` before
// these tests, so a destroyed environment with a passed isolation proof exists.

import { expect, test } from "@playwright/test";

import { OWNER, signIn, VIEWER } from "./auth";

test("an owner sees an environment's isolation proof", async ({ page }) => {
  await signIn(page, OWNER);
  await page.goto("/lab?include=ended");
  await expect(page.getByRole("heading", { level: 1, name: "Security Lab" })).toBeVisible();
  const env = page.locator('[data-testid^="environment-vl"]').first();
  await expect(env).toContainText("isolation passed");
  await env.getByRole("link").click();
  await expect(page.getByRole("heading", { name: "Isolation", exact: true })).toBeVisible();
  const checks = page.locator('[data-testid^="check-"]');
  await expect(checks).toHaveCount(4);
  for (const check of await checks.all()) await expect(check).toContainText("blocked");
});

test("an owner records an experiment and carries a finding to verified", async ({ page }) => {
  test.setTimeout(60_000);
  await signIn(page, OWNER);
  await page.goto("/lab/targets");
  await expect(page.locator('[data-testid^="target-"]')).toHaveCount(5);

  const title = `e2e experiment ${Date.now().toString(36)}`;
  await page.getByRole("link", { name: "Experiments & findings" }).click();
  await page.getByLabel("Title", { exact: true }).fill(title);
  await page.getByLabel("Technique").selectOption("static-analysis");
  await page.getByLabel("Target").selectOption("vt-02-fmt");
  await page.getByLabel("Hypothesis").fill("The log call passes a user string as the format.");
  await page.getByLabel("Method").fill("Read the source; build with -Wformat-security.");
  await page.getByRole("button", { name: "Record experiment" }).click();
  await expect(page.getByRole("heading", { name: title })).toBeVisible();

  await page.getByLabel("Finding", { exact: true }).fill("User-controlled format string");
  await page.getByLabel("CWE").fill("CWE-134");
  await page.getByLabel("Description").fill("The player name is printed with printf(name).");
  await page.getByRole("button", { name: "Record finding" }).click();
  const finding = page.locator('[data-testid^="finding-"]').first();
  await expect(finding).toContainText("Open");

  await finding.getByRole("textbox").fill('Print with printf("%s", name).');
  await finding.getByRole("button", { name: "Mark mitigated" }).click();
  await expect(finding).toContainText("Mitigated");
  await finding.getByRole("textbox").fill("vt-02-fmt fixed build passes the trigger unchanged.");
  await finding.getByRole("button", { name: "Mark verified" }).click();
  await expect(finding).toContainText("Verified:");
});

test("a viewer reads the lab but cannot start environments or record findings", async ({ page }) => {
  await signIn(page, VIEWER);
  await page.goto("/lab");
  await expect(page.getByRole("heading", { level: 1, name: "Security Lab" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Start environment" })).toHaveCount(0);
  await page.goto("/lab/research");
  await expect(page.getByRole("button", { name: "Record experiment" })).toHaveCount(0);
});
