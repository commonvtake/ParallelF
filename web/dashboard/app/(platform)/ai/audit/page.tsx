import type { Metadata } from "next";

import { AuditLog, auditCursor } from "@/components/audit-log";
import { PageHeader } from "@/components/page-header";
import { AI_TABS, SectionTabs } from "@/components/section-tabs";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { AuditPage as AuditPageData, AuditVerification } from "@/lib/api/types";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Audit · AI Investigator" };

function linkFor(resourceType: string, resourceId: string): string | undefined {
  return resourceType === "investigation" ? `/ai/investigations/${resourceId}` : undefined;
}

export default async function AIAuditPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const cursor = auditCursor((await searchParams).before);
  const session = await requireSession();
  const [page, verification] = await Promise.all([
    gatewayGet<AuditPageData>(session, `/api/v1/ai/audit?limit=50${cursor ? `&before=${cursor}` : ""}`),
    gatewayGet<AuditVerification>(session, "/api/v1/ai/audit/verify"),
  ]);
  redirectIfUnauthorized(session, page, verification);

  return (
    <>
      <PageHeader
        title="AI Investigator"
        summary="Every investigation requested, finished and approved, hash-chained."
      />
      <SectionTabs label="AI Investigator" tabs={AI_TABS} current="/ai/audit" />
      <AuditLog page={page} verification={verification} basePath="/ai/audit" linkFor={linkFor} />
    </>
  );
}
