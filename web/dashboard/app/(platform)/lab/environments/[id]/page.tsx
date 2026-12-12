import type { Metadata } from "next";
import Link from "next/link";

import { ApiError } from "@/components/api-error";
import { AutoRefresh } from "@/components/cloud/auto-refresh";
import { ConfirmDelete } from "@/components/cloud/confirm-delete";
import { Card, PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { StatusBadge } from "@/components/status-badge";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { LabEnvironment, Me } from "@/lib/api/types";
import { stateLabel } from "@/lib/cloud";
import { formatTimestamp } from "@/lib/format";
import { environmentTone, formatTTL, inFlight, isolationTone } from "@/lib/lab";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Environment · Security Lab" };

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap gap-x-3 py-1 text-sm">
      <dt className="w-32 text-slate-500">{label}</dt>
      <dd className="text-slate-900">{children}</dd>
    </div>
  );
}

export default async function EnvironmentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const session = await requireSession();
  const [env, me] = await Promise.all([
    gatewayGet<LabEnvironment>(session, `/api/v1/lab/environments/${encodeURIComponent(id)}`),
    gatewayGet<Me>(session, "/api/v1/core/me"),
  ]);
  redirectIfUnauthorized(session, env, me);
  const canManage = me.ok && me.data.permissions.includes("lab.environments.manage");

  return (
    <>
      <PageHeader title="Security Lab" summary="One isolated environment and the proof of its isolation." />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab" />
      {!env.ok ? (
        <ApiError what="the environment" status={env.status} problem={env.problem} />
      ) : (
        <div className="space-y-6">
          <AutoRefresh active={inFlight(env.data.state)} intervalMs={5000} />
          <Card title={env.data.name}>
            <dl>
              <Row label="State">
                <span className="flex flex-wrap items-center gap-2">
                  <StatusBadge tone={environmentTone(env.data.state)}>
                    {stateLabel(env.data.state)}
                  </StatusBadge>
                  <span data-testid="environment-status">{env.data.status_message}</span>
                </span>
              </Row>
              {env.data.failure ? <Row label="Failure">{env.data.failure}</Row> : null}
              <Row label="Network">
                {env.data.network_id ? (
                  <Link href="/cloud/networks" className="font-mono hover:underline">
                    {env.data.cidr}
                  </Link>
                ) : (
                  "—"
                )}
              </Row>
              <Row label="Lifetime">
                {formatTTL(env.data.ttl_seconds)}, ends {formatTimestamp(env.data.expires_at)}
              </Row>
              <Row label="Started">
                {formatTimestamp(env.data.created_at)} by {env.data.created_by}
              </Row>
            </dl>
            {canManage && !["DESTROYING", "DESTROYED"].includes(env.data.state) ? (
              <div className="mt-4">
                <ConfirmDelete
                  noun="environment"
                  name={env.data.name}
                  path={`lab/environments/${env.data.id}`}
                  verb="Destroy"
                />
              </div>
            ) : null}
          </Card>

          <Card title="Workloads">
            {env.data.workloads.length === 0 ? (
              <p className="text-sm text-slate-600">Not provisioned yet.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {env.data.workloads.map((w) => (
                  <li key={w.id}>
                    <Link href={`/cloud/workloads/${w.id}`} className="font-medium hover:underline">
                      {w.name}
                    </Link>{" "}
                    <span className="text-slate-600">
                      {w.role} · <span className="font-mono">{w.ip || "no address yet"}</span> ·{" "}
                      {stateLabel(w.state)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Isolation">
            <p className="mb-3 flex items-center gap-2 text-sm">
              <StatusBadge tone={isolationTone(env.data.isolation.status)}>
                {stateLabel(env.data.isolation.status)}
              </StatusBadge>
              {env.data.isolation.verified_at
                ? `verified ${formatTimestamp(env.data.isolation.verified_at)}`
                : null}
            </p>
            {(env.data.isolation.checks ?? []).length === 0 ? (
              <p className="text-sm text-slate-600">The probe has not reported yet.</p>
            ) : (
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Isolation checks</caption>
                <thead className="text-xs text-slate-500 uppercase">
                  <tr>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Attempt
                    </th>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Seen by sensor
                    </th>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Replies
                    </th>
                    <th scope="col" className="py-2 pr-4 font-medium">
                      Verdict
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(env.data.isolation.checks ?? []).map((c) => (
                    <tr key={c.probe} data-testid={`check-${c.probe}`}>
                      <th scope="row" className="py-2 pr-4 font-mono font-normal">
                        {c.probe}
                      </th>
                      <td className="py-2 pr-4 tabular-nums">{c.observed}</td>
                      <td className="py-2 pr-4 tabular-nums">{c.replies}</td>
                      <td className="py-2 pr-4">
                        <StatusBadge tone={c.passed ? "ok" : "down"}>
                          {c.passed ? "blocked" : "breach"}
                        </StatusBadge>
                        <span className="block text-xs text-slate-600">{c.detail}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {env.data.isolation.alerts?.length ? (
              <p className="mt-3 text-xs text-slate-600">
                NetGuard alerts raised by the probe (closed as the self-test):{" "}
                {env.data.isolation.alerts.map((a, i) => (
                  <span key={a}>
                    {i > 0 ? ", " : null}
                    <Link href={`/network/alerts/${a}`} className="font-mono hover:underline">
                      {a.slice(0, 8)}
                    </Link>
                  </span>
                ))}
              </p>
            ) : null}
          </Card>
        </div>
      )}
    </>
  );
}
