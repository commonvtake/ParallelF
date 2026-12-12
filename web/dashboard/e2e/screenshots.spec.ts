// Screenshots of the running platform for the README (docs/images).
//
//   PF_SCREENSHOT_DIR=../../docs/images pnpm exec playwright test screenshots
//
// Skipped unless PF_SCREENSHOT_DIR is set. The dashboard test creates a
// small, real workload first so the Cloud pages show something running,
// and deletes it afterwards. The Grafana test also needs
// PF_GRAFANA_ADMIN_PASSWORD and the observability profile (`make obs-up`).

import path from "node:path";

import { expect, type Page, test } from "@playwright/test";

import { OWNER, signIn } from "./auth";

const DIR = process.env.PF_SCREENSHOT_DIR ?? "";
const GRAFANA_PASSWORD = process.env.PF_GRAFANA_ADMIN_PASSWORD ?? "";

test.use({ viewport: { width: 1440, height: 900 }, colorScheme: "light" });

async function shot(page: Page, name: string): Promise<void> {
  await page.waitForLoadState("networkidle");
  await page.screenshot({ path: path.join(DIR, `${name}.png`), fullPage: false });
}

/** Calls the dashboard's backend-for-frontend as the signed-in page would. */
async function bff<T>(page: Page, method: string, apiPath: string, body?: unknown): Promise<T> {
  return page.evaluate(
    async ({ method, apiPath, body }) => {
      const response = await fetch(`/bff/api/${apiPath}`, {
        method,
        headers: body === undefined ? {} : { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`${method} ${apiPath}: ${response.status}`);
      return response.status === 204 ? null : await response.json();
    },
    { method, apiPath, body },
  ) as Promise<T>;
}

test("dashboard screenshots", async ({ page }) => {
  test.skip(!DIR, "set PF_SCREENSHOT_DIR to take screenshots");
  test.setTimeout(600_000);
  await signIn(page, OWNER);

  const suffix = Date.now().toString(36);
  const project = await bff<{ id: string }>(page, "POST", "core/projects", {
    slug: `demo-${suffix}`,
    name: "Demo",
  });
  const network = await bff<{ id: string; name: string }>(page, "POST", "cloud/networks", {
    project_id: project.id,
    name: `demo-net-${suffix}`,
    kind: "nat",
    cidr: `10.201.${Math.floor(Math.random() * 256)}.0/24`,
  });
  const vm = await bff<{ id: string; name: string }>(page, "POST", "cloud/workloads", {
    project_id: project.id,
    name: `demo-vm-${suffix}`,
    template: "cirros",
    network_id: network.id,
  });

  const lab = await bff<{ id: string; name: string }>(page, "POST", "lab/environments", {
    name: `demo-lab-${suffix}`.slice(0, 24),
    project_id: project.id,
    ttl_seconds: 1800,
  });

  try {
    await page.goto(`/cloud/workloads/${vm.id}`);
    await expect(page.getByRole("heading", { level: 2, name: new RegExp(vm.name) })).toContainText(
      "Running",
      {
        timeout: 180_000,
      },
    );

    await page.goto("/");
    await expect(page.getByText("All components operational")).toBeVisible();
    await shot(page, "overview");

    await page.goto("/vpn");
    await shot(page, "vpn");
    await page.goto("/network");
    await shot(page, "network");
    // The incident with the most alerts (verify-netguard's), and its investigation.
    const incidents = await bff<{ items: { id: string; alert_count: number }[] }>(
      page,
      "GET",
      "network/incidents",
    );
    const incident = [...incidents.items].sort((a, b) => b.alert_count - a.alert_count)[0];
    if (incident) {
      await page.goto(`/network/incidents/${incident.id}`);
      await shot(page, "network-incident");
    }
    const investigations = await bff<{ items: { id: string; incident_id: string }[] }>(
      page,
      "GET",
      "ai/investigations",
    );
    const investigation =
      investigations.items.find((i) => i.incident_id === incident?.id) ?? investigations.items[0];
    if (investigation) {
      await page.goto(`/ai/investigations/${investigation.id}`);
      await shot(page, "ai-investigation");
    }

    // The lab environment is READY only once the sensor has seen its probe fail to get out.
    await expect
      .poll(async () => (await bff<{ state: string }>(page, "GET", `lab/environments/${lab.id}`)).state, {
        timeout: 300_000,
        intervals: [5_000],
      })
      .toBe("READY");
    await page.goto("/lab");
    await shot(page, "lab");
    await page.goto(`/lab/environments/${lab.id}`);
    await shot(page, "lab-environment");

    // By now the VM has run for a few minutes: enough points for its charts.
    await page.goto(`/cloud/workloads/${vm.id}?window=15m`);
    await shot(page, "cloud-workload");
  } finally {
    await bff(page, "DELETE", `lab/environments/${lab.id}?confirm=${lab.name}`).catch(() => undefined);
    await bff(page, "DELETE", `cloud/workloads/${vm.id}?confirm=${vm.name}`).catch(() => undefined);
    await expect
      .poll(async () => (await bff<{ state: string }>(page, "GET", `cloud/workloads/${vm.id}`)).state, {
        timeout: 120_000,
      })
      .toBe("DELETED");
    await bff(page, "DELETE", `cloud/networks/${network.id}?confirm=${network.name}`).catch(() => undefined);
    await bff(page, "DELETE", `core/projects/${project.id}`).catch(() => undefined);
  }
});

test("grafana screenshot", async ({ page }) => {
  test.skip(!DIR || !GRAFANA_PASSWORD, "set PF_SCREENSHOT_DIR and PF_GRAFANA_ADMIN_PASSWORD");
  const grafana = process.env.PF_GRAFANA_URL ?? "http://localhost:3001";

  await page.goto(`${grafana}/login`);
  await page.locator('input[name="user"]').fill("admin");
  await page.locator('input[name="password"]').fill(GRAFANA_PASSWORD);
  await page.locator('button[type="submit"]').click();
  await page.waitForURL((url) => !url.pathname.startsWith("/login"));

  await page.goto(`${grafana}/d/pf-overview?orgId=1&from=now-30m&to=now&kiosk`);
  await page.waitForTimeout(5_000); // panels render after their queries return
  await shot(page, "grafana-overview");
});
