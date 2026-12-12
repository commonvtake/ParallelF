import type { Metadata } from "next";
import Link from "next/link";

import { ApiError } from "@/components/api-error";
import { AutoRefresh } from "@/components/cloud/auto-refresh";
import { Card, PageHeader } from "@/components/page-header";
import { AI_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import { engineLabel, inProgress, investigationTone, statusLabel } from "@/lib/ai";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { AIInfo, AIInvestigationList } from "@/lib/api/types";
import { formatTimestamp } from "@/lib/format";
import { SECTIONS } from "@/lib/nav";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "AI Investigator" };

const summary = SECTIONS.find((section) => section.href === "/ai")?.summary ?? "";

export default async function AIPage() {
  const session = await requireSession();
  const [info, investigations] = await Promise.all([
    gatewayGet<AIInfo>(session, "/api/v1/ai/info"),
    gatewayGet<AIInvestigationList>(session, "/api/v1/ai/investigations?limit=100"),
  ]);
  redirectIfUnauthorized(session, info, investigations);

  return (
    <>
      <PageHeader title="AI Investigator" summary={summary} />
      <SectionTabs label="AI Investigator" tabs={AI_TABS} current="/ai" />
      <AutoRefresh
        active={investigations.ok && investigations.data.items.some((i) => inProgress(i.status))}
        intervalMs={3000}
      />
      <div className="space-y-6">
        <Card title="Investigations">
          {!investigations.ok ? (
            <ApiError what="investigations" status={investigations.status} problem={investigations.problem} />
          ) : investigations.data.items.length === 0 ? (
            <p className="text-sm text-slate-600">
              No investigations yet. Open an incident in{" "}
              <Link href="/network/incidents" className="underline">
                Network Monitoring
              </Link>{" "}
              and choose <span className="font-medium">Investigate with AI</span>.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {investigations.data.items.map((inv) => (
                <li key={inv.id} data-testid={`investigation-${inv.id}`} className="py-3 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/ai/investigations/${inv.id}`}
                      className="font-medium text-slate-900 hover:underline"
                    >
                      {inv.report?.summary.slice(0, 120) ??
                        `Investigation of incident ${inv.incident_id.slice(0, 8)}`}
                    </Link>
                    <StatusBadge tone={investigationTone(inv.status)}>{statusLabel(inv.status)}</StatusBadge>
                    {inv.approval ? <StatusBadge tone="ok">Approved</StatusBadge> : null}
                  </span>
                  <span className="mt-1 block text-xs text-slate-600">
                    {engineLabel(inv)} · {inv.usage.tool_calls} tool calls · requested by{" "}
                    {inv.requested_by_name} {inv.created_at ? formatTimestamp(inv.created_at) : ""}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="Service">
          {info.ok ? (
            <ul className="divide-y divide-slate-100">
              {info.data.capabilities.map((capability) => (
                <li key={capability.name} className="flex flex-wrap items-start justify-between gap-3 py-3">
                  <div>
                    <p className="font-mono text-sm text-slate-900">{capability.name}</p>
                    <p className="text-sm text-slate-600">{capability.description}</p>
                  </div>
                  <StatusBadge tone={capability.status === "available" ? "ok" : "neutral"}>
                    {capability.status === "available" ? "Available" : "Not implemented"}
                  </StatusBadge>
                </li>
              ))}
            </ul>
          ) : (
            <ApiError what="the AI service" status={info.status} problem={info.problem} />
          )}
          <p className="mt-3 text-xs text-slate-500">
            The investigator can only read: bounded queries over NetGuard telemetry and Cloud workloads, as a
            service account with read permissions. A report is validated only when every claim cites evidence
            a tool returned in that investigation.
          </p>
        </Card>
      </div>
    </>
  );
}
