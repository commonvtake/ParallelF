import type { Metadata } from "next";

import { AuditLog, auditCursor } from "@/components/audit-log";
import { PageHeader } from "@/components/page-header";
import { LAB_TABS, SectionTabs } from "@/components/section-tabs";
import { gatewayGet, redirectIfUnauthorized } from "@/lib/api/gateway";
import type { AuditPage as AuditPageData, AuditVerification } from "@/lib/api/types";
import { requireSession } from "@/lib/session/session";

export const metadata: Metadata = { title: "Audit · Security Lab" };

function linkFor(resourceType: string, resourceId: string): string | undefined {
  if (resourceType === "environment") return `/lab/environments/${resourceId}`;
  if (resourceType === "experiment") return `/lab/research/${resourceId}`;
  return undefined;
}

export default async function LabAuditPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const cursor = auditCursor((await searchParams).before);
  const session = await requireSession();
  const [page, verification] = await Promise.all([
    gatewayGet<AuditPageData>(session, `/api/v1/lab/audit?limit=50${cursor ? `&before=${cursor}` : ""}`),
    gatewayGet<AuditVerification>(session, "/api/v1/lab/audit/verify"),
  ]);
  redirectIfUnauthorized(session, page, verification);

  return (
    <>
      <PageHeader
        title="Security Lab"
        summary="Every environment, isolation verdict, experiment and finding change, hash-chained."
      />
      <SectionTabs label="Security Lab" tabs={LAB_TABS} current="/lab/audit" />
      <AuditLog page={page} verification={verification} basePath="/lab/audit" linkFor={linkFor} />
    </>
  );
}
