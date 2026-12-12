import type { Metadata } from "next";
import Link from "next/link";

import { ApiError } from "@/components/api-error";
import { AutoRefresh } from "@/components/cloud/auto-refresh";
import { EnvironmentCreate } from "@/components/lab/environment-create";
import { Card, PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { LabEnvironmentList, Me, NetworkSensorList, ProjectPage } from "@/lib/api/types";
import { stateLabel } from "@/lib/cloud";
import { formatTimestamp } from "@/lib/format";
import { environmentTone, formatTTL, inFlight, isolationTone } from "@/lib/lab";
import { SECTIONS } from "@/lib/nav";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Security Lab" };

const summary = SECTIONS.find((section) => section.href === "/lab")?.summary ?? "";

export default async function LabPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const ended = (await searchParams).include === "ended";
  const session = await requireSession();
  const [envs, sensors, projects, me] = await Promise.all([
    gatewayGet<LabEnvironmentList>(session, `/api/v1/lab/environments${ended ? "?include=ended" : ""}`),
    gatewayGet<NetworkSensorList>(session, "/api/v1/network/sensors"),
    gatewayGet<ProjectPage>(session, "/api/v1/core/projects?limit=200"),
    gatewayGet<Me>(session, "/api/v1/core/me"),
  ]);
  redirectIfUnauthorized(session, envs, sensors, projects, me);
  const canManage = me.ok && me.data.permissions.includes("lab.environments.manage");
  const sensorHealthy =
    sensors.ok && sensors.data.items.some((s) => s.status === "reporting" && !s.engine_error);

  return (
    <>
      <PageHeader title="Security Lab" summary={summary} />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab" />
      <AutoRefresh active={envs.ok && envs.data.items.some((e) => inFlight(e.state))} intervalMs={5000} />
      <div className="space-y-6">
        <Card title="Environments">
          <nav aria-label="Environment filter" className="mb-3 flex gap-3 text-sm">
            <Link
              href="/lab"
              aria-current={ended ? undefined : "page"}
              className={ended ? "text-slate-600 hover:underline" : "font-medium underline"}
            >
              Active
            </Link>
            <Link
              href="/lab?include=ended"
              aria-current={ended ? "page" : undefined}
              className={ended ? "font-medium underline" : "text-slate-600 hover:underline"}
            >
              All
            </Link>
          </nav>
          {!envs.ok ? (
            <ApiError what="lab environments" status={envs.status} problem={envs.problem} />
          ) : envs.data.items.length === 0 ? (
            <p data-testid="no-environments" className="text-sm text-slate-600">
              No {ended ? "" : "active "}lab environments.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {envs.data.items.map((e) => (
                <li key={e.id} data-testid={`environment-${e.name}`} className="py-3 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/lab/environments/${e.id}`}
                      className="font-medium text-slate-900 hover:underline"
                    >
                      {e.name}
                    </Link>
                    <StatusBadge tone={environmentTone(e.state)}>{stateLabel(e.state)}</StatusBadge>
                    <StatusBadge
                      tone={isolationTone(e.isolation.status)}
                    >{`isolation ${e.isolation.status}`}</StatusBadge>
                  </span>
                  <span className="mt-1 block text-xs text-slate-600">
                    {e.cidr ?? "no network yet"} · {formatTTL(e.ttl_seconds)} · ends{" "}
                    {formatTimestamp(e.expires_at)} · {e.status_message}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {canManage ? (
          <Card title="Start an environment">
            {!sensorHealthy ? (
              <p
                data-testid="lab-sensor-gate"
                className="mb-3 rounded-md border border-amber-200 bg-amber-50 p-2 text-sm text-amber-900"
              >
                No healthy NetGuard sensor is reporting. Environments start only while one is, because their
                isolation is proven from what the sensor sees (see docs/netguard.md).
              </p>
            ) : null}
            {projects.ok ? (
              <EnvironmentCreate projects={projects.data.items} />
            ) : (
              <ApiError what="projects" status={projects.status} problem={projects.problem} />
            )}
            <p className="mt-3 text-xs text-slate-500">
              Each environment is one VM on its own lab network with no route out. Before it is READY its
              probe tries to reach the internet and the VPN; the sensor must see every attempt and no reply.
            </p>
          </Card>
        ) : null}
      </div>
    </>
  );
}
