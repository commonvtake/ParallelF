import type { Metadata } from "next";
import Link from "next/link";

import { ApiError } from "@/components/api-error";
import { ExperimentConclude, FindingAdvance, FindingCreate } from "@/components/lab/finding-forms";
import { Card, PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { LabExperimentDetail, Me } from "@/lib/api/types";
import { stateLabel } from "@/lib/cloud";
import { formatTimestamp } from "@/lib/format";
import { findingTone, shortDigest } from "@/lib/lab";
import { severityTone } from "@/lib/netguard";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Experiment · Security Lab" };

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <h3 className="text-xs font-medium tracking-wide text-slate-500 uppercase">{label}</h3>
      <p className="mt-1 text-sm whitespace-pre-wrap text-slate-900">{value || "—"}</p>
    </div>
  );
}

export default async function ExperimentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const session = await requireSession();
  const [x, me] = await Promise.all([
    gatewayGet<LabExperimentDetail>(session, `/api/v1/lab/experiments/${encodeURIComponent(id)}`),
    gatewayGet<Me>(session, "/api/v1/core/me"),
  ]);
  redirectIfUnauthorized(session, x, me);
  const canRecord = me.ok && me.data.permissions.includes("lab.findings.manage");

  return (
    <>
      <PageHeader title="Security Lab" summary="An experiment, its findings and how each was verified." />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab/research" />
      {!x.ok ? (
        <ApiError what="the experiment" status={x.status} problem={x.problem} />
      ) : (
        <div className="space-y-6">
          <Card title={x.data.title}>
            <p className="mb-4 flex flex-wrap items-center gap-2 text-xs text-slate-600">
              <StatusBadge tone={x.data.status === "concluded" ? "ok" : "warn"}>
                {stateLabel(x.data.status)}
              </StatusBadge>
              {x.data.technique}
              {x.data.target_id ? (
                <>
                  {" · "}
                  <Link href="/lab/targets" className="font-mono hover:underline">
                    {x.data.target_id}
                  </Link>{" "}
                  pinned to <span className="font-mono">{shortDigest(x.data.target_sha256)}</span>
                </>
              ) : null}
              {x.data.environment_id ? (
                <>
                  {" · "}
                  <Link href={`/lab/environments/${x.data.environment_id}`} className="hover:underline">
                    environment
                  </Link>
                </>
              ) : null}
              {" · "}by {x.data.created_by}, {formatTimestamp(x.data.created_at)}
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Hypothesis" value={x.data.hypothesis} />
              <Field label="Method" value={x.data.method} />
              <Field label="Observations" value={x.data.observations} />
              <Field label="Result" value={x.data.result} />
            </div>
          </Card>

          <Card title="Findings">
            {x.data.findings.length === 0 ? (
              <p className="text-sm text-slate-600">No findings recorded.</p>
            ) : (
              <ul className="divide-y divide-slate-100">
                {x.data.findings.map((f) => (
                  <li key={f.id} data-testid={`finding-${f.id}`} className="py-3 text-sm">
                    <span className="flex flex-wrap items-center gap-2 font-medium text-slate-900">
                      {f.title}
                      {f.cwe ? (
                        <span className="font-mono text-xs font-normal text-slate-600">{f.cwe}</span>
                      ) : null}
                      <StatusBadge tone={severityTone(f.severity)}>{stateLabel(f.severity)}</StatusBadge>
                      <StatusBadge tone={findingTone(f.status)}>{stateLabel(f.status)}</StatusBadge>
                    </span>
                    <p className="mt-1 whitespace-pre-wrap text-slate-700">{f.description}</p>
                    {f.mitigation ? (
                      <p className="mt-1 text-xs text-slate-600">Mitigation: {f.mitigation}</p>
                    ) : null}
                    {f.verification ? (
                      <p className="mt-1 text-xs text-slate-600">Verified: {f.verification}</p>
                    ) : null}
                    {canRecord ? <FindingAdvance finding={f} /> : null}
                  </li>
                ))}
              </ul>
            )}
            {canRecord ? (
              <div className="mt-4 border-t border-slate-100 pt-4">
                <FindingCreate experimentId={x.data.id} />
              </div>
            ) : null}
          </Card>

          {canRecord && x.data.status === "open" ? (
            <Card title="Conclude">
              <ExperimentConclude experimentId={x.data.id} />
            </Card>
          ) : null}
        </div>
      )}
    </>
  );
}
