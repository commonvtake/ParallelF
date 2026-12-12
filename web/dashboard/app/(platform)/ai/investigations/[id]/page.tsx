import type { Metadata } from "next";
import Link from "next/link";

import { ApproveForm } from "@/components/ai/approve-form";
import { ApiError } from "@/components/api-error";
import { AutoRefresh } from "@/components/cloud/auto-refresh";
import { Card, PageHeader } from "@/components/page-header";
import { AI_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import {
  engineLabel,
  evidenceHref,
  formatBytes,
  inProgress,
  investigationTone,
  statusLabel,
  subsystemHref,
  unverified,
} from "@/lib/ai";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { AIInvestigationDetail, Me } from "@/lib/api/types";
import { stateLabel } from "@/lib/cloud";
import { formatTimestamp } from "@/lib/format";
import { severityTone } from "@/lib/netguard";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Investigation · AI Investigator" };

function Evidence({ ids }: { ids: readonly string[] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {ids.map((id) => {
        const href = evidenceHref(id);
        const label = id.length > 22 ? `${id.slice(0, 22)}…` : id;
        return href ? (
          <Link
            key={id}
            href={href}
            title={id}
            className="rounded bg-slate-100 px-1.5 font-mono text-xs hover:underline"
          >
            {label}
          </Link>
        ) : (
          <span key={id} title={id} className="rounded bg-slate-100 px-1.5 font-mono text-xs">
            {label}
          </span>
        );
      })}
    </span>
  );
}

export default async function InvestigationPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const session = await requireSession();
  const [inv, me] = await Promise.all([
    gatewayGet<AIInvestigationDetail>(session, `/api/v1/ai/investigations/${encodeURIComponent(id)}`),
    gatewayGet<Me>(session, "/api/v1/core/me"),
  ]);
  redirectIfUnauthorized(session, inv, me);
  const canApprove = me.ok && me.data.permissions.includes("ai.reports.approve");

  if (!inv.ok) {
    return (
      <>
        <PageHeader title="AI Investigator" summary="One investigation." />
        <ApiError what="the investigation" status={inv.status} problem={inv.problem} />
      </>
    );
  }
  const d = inv.data;
  const flagged = unverified(d.validation);

  return (
    <>
      <PageHeader
        title="AI Investigator"
        summary="An investigation: its report, the validator's verdict and every step."
      />
      <SectionTabs label="AI Investigator" tabs={AI_TABS} current="/ai" />
      <AutoRefresh active={inProgress(d.status)} intervalMs={2000} />
      <div className="space-y-6">
        <Card title="Investigation">
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span data-testid="investigation-status">
              <StatusBadge tone={investigationTone(d.status)}>{statusLabel(d.status)}</StatusBadge>
            </span>
            {d.approval ? <StatusBadge tone="ok">Approved</StatusBadge> : null}
            <span className="text-slate-600">
              of{" "}
              <Link href={`/network/incidents/${d.incident_id}`} className="underline">
                incident {d.incident_id.slice(0, 8)}
              </Link>{" "}
              by {engineLabel(d)}, requested by {d.requested_by_name}
            </span>
          </p>
          {d.error ? <p className="mt-2 text-sm text-rose-700">{d.error}</p> : null}
          <p className="mt-2 text-xs text-slate-600">
            {d.usage.tool_calls} tool calls · {d.usage.input_tokens.toLocaleString("en-US")} input and{" "}
            {d.usage.output_tokens.toLocaleString("en-US")} output tokens · data sent to the model provider:{" "}
            {formatBytes(d.usage.bytes_sent)}
          </p>
          {d.approval ? (
            <p className="mt-2 text-sm text-slate-700">
              Approved by {d.approval.by_name} {formatTimestamp(d.approval.at)}
              {d.approval.note ? `: ${d.approval.note}` : ""}
            </p>
          ) : null}
        </Card>

        {d.report ? (
          <Card title="Report">
            <p className="mb-3 rounded-md border border-amber-200 bg-amber-50 p-2 text-xs text-amber-900">
              AI-generated: analyst review required.{" "}
              {d.validation?.valid
                ? "The citation validator verified every claim against evidence retrieved in this investigation."
                : "Some claims failed citation validation; they are marked below."}
            </p>
            <p className="flex flex-wrap items-center gap-2 text-sm">
              <StatusBadge tone={severityTone(d.report.severity_assessment)}>
                {stateLabel(d.report.severity_assessment)}
              </StatusBadge>
              <span className="text-slate-600">confidence {d.report.confidence}</span>
            </p>
            <p data-testid="report-summary" className="mt-3 text-sm whitespace-pre-wrap text-slate-900">
              {d.report.summary}
            </p>

            <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">Claims</h3>
            <ol className="mt-2 space-y-2">
              {d.report.claims.map((c) => (
                <li key={c.id} data-testid={`claim-${c.id}`} className="text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-slate-500">{c.id}</span>
                    <StatusBadge tone={flagged.has(c.id) ? "down" : "ok"}>
                      {flagged.has(c.id) ? "Unverified" : "Verified"}
                    </StatusBadge>
                    <span className="text-slate-900">{c.text}</span>
                  </span>
                  <span className="mt-1 block pl-8">
                    <Evidence ids={c.evidence} />
                  </span>
                </li>
              ))}
            </ol>

            {d.report.timeline.length ? (
              <>
                <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">Timeline</h3>
                <ol className="mt-2 space-y-1 text-sm">
                  {d.report.timeline.map((t, i) => (
                    <li key={`${t.time}-${i}`} className="flex flex-wrap gap-2">
                      <span className="font-mono text-xs text-slate-500">{formatTimestamp(t.time)}</span>
                      <span>{t.event}</span>
                      <Evidence ids={t.evidence} />
                    </li>
                  ))}
                </ol>
              </>
            ) : null}

            {d.report.hypotheses.length ? (
              <>
                <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">
                  Hypotheses
                </h3>
                <ul className="mt-2 space-y-1 text-sm">
                  {d.report.hypotheses.map((h, i) => (
                    <li key={i}>
                      {h.text}{" "}
                      <span className="text-xs text-slate-500">
                        ({h.confidence} confidence; from {h.supporting_claims.join(", ")})
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}

            {d.report.gaps.length ? (
              <>
                <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">Gaps</h3>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-700">
                  {d.report.gaps.map((g, i) => (
                    <li key={i}>{g}</li>
                  ))}
                </ul>
              </>
            ) : null}

            {d.report.recommended_actions.length ? (
              <>
                <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">
                  Recommended actions (for a human)
                </h3>
                <ul className="mt-2 space-y-1 text-sm">
                  {d.report.recommended_actions.map((a, i) => (
                    <li key={i}>
                      {a.text}{" "}
                      <Link href={subsystemHref(a.subsystem)} className="text-xs underline">
                        open {a.subsystem}
                      </Link>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}

            {d.validation && !d.validation.valid ? (
              <>
                <h3 className="mt-5 text-xs font-medium tracking-wide text-slate-500 uppercase">
                  Validation problems
                </h3>
                <ul className="mt-2 space-y-1 text-sm text-rose-800">
                  {d.validation.problems.map((p, i) => (
                    <li key={i}>
                      <span className="font-mono text-xs">{p.where}</span> {p.rule}: {p.detail}
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </Card>
        ) : null}

        {canApprove && d.status === "validated" && !d.approval ? (
          <Card title="Approve">
            <ApproveForm investigationId={d.id} />
          </Card>
        ) : null}

        <Card title={`Steps (${d.steps.length})`}>
          {d.steps.length === 0 ? (
            <p className="text-sm text-slate-600">No steps yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Steps</caption>
                <thead className="text-xs text-slate-500 uppercase">
                  <tr>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      #
                    </th>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Step
                    </th>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Result
                    </th>
                    <th scope="col" className="py-2 pr-4 text-right font-medium">
                      Time
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {d.steps.map((s) => (
                    <tr key={s.seq} data-testid={`step-${s.seq}`} className="align-top">
                      <td className="py-2 pr-4 tabular-nums text-slate-500">{s.seq}</td>
                      <th scope="row" className="py-2 pr-4 font-normal">
                        <span className="font-mono">{s.name}</span>
                        {s.kind === "tool" ? (
                          <span className="block font-mono text-xs break-all text-slate-500">
                            {JSON.stringify(s.arguments)}
                          </span>
                        ) : (
                          <span className="block text-xs text-slate-500">
                            model turn · {s.input_tokens} in / {s.output_tokens} out ·{" "}
                            {formatBytes(s.bytes_sent)} sent
                          </span>
                        )}
                      </th>
                      <td className="py-2 pr-4 text-xs text-slate-600">
                        {s.error ? (
                          <span className="text-rose-700">{s.error}</span>
                        ) : s.kind === "tool" ? (
                          `${s.evidence_ids.length} records · sha256 ${s.output_sha256.slice(0, 12)}…`
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="py-2 pr-4 text-right text-xs text-slate-600 tabular-nums">
                        {s.duration_ms} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
