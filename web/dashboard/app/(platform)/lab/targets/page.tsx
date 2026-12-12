import type { Metadata } from "next";

import { ApiError } from "@/components/api-error";
import { Card, PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { LabTargetList } from "@/lib/api/types";
import { shortDigest } from "@/lib/lab";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Targets · Security Lab" };

export default async function TargetsPage() {
  const session = await requireSession();
  const targets = await gatewayGet<LabTargetList>(session, "/api/v1/lab/targets");
  redirectIfUnauthorized(session, targets);

  return (
    <>
      <PageHeader
        title="Security Lab"
        summary="Small programs written for this lab, each with a vulnerable and a fixed version and a check that proves the difference."
      />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab/targets" />
      <Card title="Educational targets">
        {!targets.ok ? (
          <ApiError what="targets" status={targets.status} problem={targets.problem} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Targets</caption>
              <thead className="text-xs text-slate-500 uppercase">
                <tr>
                  <th scope="col" className="py-2 pr-4 font-medium">
                    Target
                  </th>
                  <th scope="col" className="py-2 pr-4 font-medium">
                    Weakness
                  </th>
                  <th scope="col" className="py-2 pr-4 font-medium">
                    Sources (SHA-256)
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {targets.data.items.map((t) => (
                  <tr key={t.id} data-testid={`target-${t.id}`} className="align-top">
                    <th scope="row" className="py-3 pr-4 font-medium text-slate-900">
                      {t.title}
                      <span className="block font-mono text-xs font-normal text-slate-500">
                        {t.source_path}
                        {t.has_fuzzer ? " · fuzzer" : ""}
                      </span>
                    </th>
                    <td className="py-3 pr-4 font-mono text-xs">{t.cwe.join(", ")}</td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                      vuln {shortDigest(t.vuln_sha256)}
                      <br />
                      fixed {shortDigest(t.fixed_sha256)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-3 text-xs text-slate-500">
          <code className="font-mono">make lab-targets</code> builds every target four ways (no mitigations,
          distro defaults, hardened, AddressSanitizer) in a container with no network and writes the
          mitigation matrix.
        </p>
      </Card>
    </>
  );
}
