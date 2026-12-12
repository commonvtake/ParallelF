import type { Metadata } from "next";
import Link from "next/link";

import { ApiError } from "@/components/api-error";
import { ExperimentCreate } from "@/components/lab/experiment-create";
import { Card, PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type {
  LabEnvironmentList,
  LabExperimentList,
  LabFindingList,
  LabTargetList,
  Me,
} from "@/lib/api/types";
import { stateLabel } from "@/lib/cloud";
import { formatTimestamp } from "@/lib/format";
import { findingTone } from "@/lib/lab";
import { severityTone } from "@/lib/netguard";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Experiments · Security Lab" };

export default async function ResearchPage() {
  const session = await requireSession();
  const [experiments, findings, targets, envs, me] = await Promise.all([
    gatewayGet<LabExperimentList>(session, "/api/v1/lab/experiments"),
    gatewayGet<LabFindingList>(session, "/api/v1/lab/findings"),
    gatewayGet<LabTargetList>(session, "/api/v1/lab/targets"),
    gatewayGet<LabEnvironmentList>(session, "/api/v1/lab/environments"),
    gatewayGet<Me>(session, "/api/v1/core/me"),
  ]);
  redirectIfUnauthorized(session, experiments, findings, targets, envs, me);
  const canRecord = me.ok && me.data.permissions.includes("lab.findings.manage");

  return (
    <>
      <PageHeader
        title="Security Lab"
        summary="Each experiment states its hypothesis and method first; each finding ends with how it was verified."
      />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab/research" />
      <div className="space-y-6">
        <Card title="Experiments">
          {!experiments.ok ? (
            <ApiError what="experiments" status={experiments.status} problem={experiments.problem} />
          ) : experiments.data.items.length === 0 ? (
            <p className="text-sm text-slate-600">No experiments recorded.</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {experiments.data.items.map((x) => (
                <li key={x.id} data-testid={`experiment-${x.id}`} className="py-3 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/lab/research/${x.id}`}
                      className="font-medium text-slate-900 hover:underline"
                    >
                      {x.title}
                    </Link>
                    <StatusBadge tone={x.status === "concluded" ? "ok" : "warn"}>
                      {stateLabel(x.status)}
                    </StatusBadge>
                  </span>
                  <span className="mt-1 block text-xs text-slate-600">
                    {x.technique}
                    {x.target_id ? ` · ${x.target_id}` : ""} · {x.finding_count} finding
                    {x.finding_count === 1 ? "" : "s"} · {formatTimestamp(x.updated_at)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="Findings">
          {!findings.ok ? (
            <ApiError what="findings" status={findings.status} problem={findings.problem} />
          ) : findings.data.items.length === 0 ? (
            <p className="text-sm text-slate-600">No findings recorded.</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {findings.data.items.map((f) => (
                <li key={f.id} className="py-3 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/lab/research/${f.experiment_id}`}
                      className="font-medium text-slate-900 hover:underline"
                    >
                      {f.title}
                    </Link>
                    {f.cwe ? <span className="font-mono text-xs text-slate-600">{f.cwe}</span> : null}
                    <StatusBadge tone={severityTone(f.severity)}>{stateLabel(f.severity)}</StatusBadge>
                    <StatusBadge tone={findingTone(f.status)}>{stateLabel(f.status)}</StatusBadge>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {canRecord ? (
          <Card title="Record an experiment">
            <ExperimentCreate
              targets={targets.ok ? targets.data.items : []}
              environments={envs.ok ? envs.data.items.filter((e) => e.state === "READY") : []}
            />
          </Card>
        ) : null}
      </div>
    </>
  );
}
