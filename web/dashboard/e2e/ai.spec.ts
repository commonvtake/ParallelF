// The AI Investigator, end to end: an owner opens an incident, investigates
// it, reviews the validated report and approves it onto the incident.

import { expect, test } from "@playwright/test";

import { OWNER, signIn, VIEWER } from "./auth";

test("an owner investigates an incident and approves the validated report", async ({ page }) => {
  test.setTimeout(90_000);
  await signIn(page, OWNER);
  const title = `e2e ai ${Date.now().toString(36)}`;
  await page.goto("/network/incidents");
  await page.getByLabel("Incident title").fill(title);
  await page.getByRole("button", { name: "Open incident" }).click();
  await expect(page.getByRole("heading", { name: title })).toBeVisible();
  const incidentUrl = page.url();

  await page.getByRole("button", { name: "Investigate with AI" }).click();
  await expect(page.getByTestId("investigation-status")).toContainText("Validated", { timeout: 60_000 });
  await expect(page.getByTestId("report-summary")).toContainText(title);
  await expect(page.getByTestId("claim-c1")).toContainText("Verified");
  await expect(page.getByTestId("step-1")).toContainText("get_incident");

  await page.getByLabel("Analyst note (optional)").fill("Reviewed in the end-to-end test.");
  await page.getByRole("button", { name: "Approve and add to the incident" }).click();
  await expect(page.getByText(/Approved by owner/)).toBeVisible();

  await page.goto(incidentUrl);
  await expect(page.getByText(/AI investigation .* approved by owner/)).toBeVisible();
});

test("a viewer reads investigations but cannot start or approve one", async ({ page }) => {
  await signIn(page, VIEWER);
  await page.goto("/ai");
  await expect(page.getByRole("heading", { level: 1, name: "AI Investigator" })).toBeVisible();
  const first = page.locator('[data-testid^="investigation-"]').first();
  await first.getByRole("link").click();
  await expect(page.getByTestId("investigation-status")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve and add to the incident" })).toHaveCount(0);
  await page.getByRole("link", { name: /^incident / }).click();
  await expect(page.getByRole("heading", { name: "AI investigation" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Investigate with AI" })).toHaveCount(0);
});
