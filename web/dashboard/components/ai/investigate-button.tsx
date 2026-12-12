"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { bff, failureMessage } from "@/lib/api/browser";
import type { AIInvestigation } from "@/lib/api/types";

/** Starts a read-only investigation of an incident and opens it. */
export function InvestigateButton({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function start(): Promise<void> {
    setBusy(true);
    setError(undefined);
    try {
      const response = await bff("ai/investigations", "POST", { incident_id: incidentId });
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      const inv = (await response.json()) as AIInvestigation;
      router.push(`/ai/investigations/${inv.id}`);
    } catch {
      setError("The dashboard server could not be reached.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <button
        type="button"
        disabled={busy}
        onClick={() => void start()}
        className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
      >
        {busy ? "Starting…" : "Investigate with AI"}
      </button>
      {error ? (
        <p role="alert" className="rounded-md border border-rose-200 bg-rose-50 p-2 text-sm text-rose-900">
          {error}
        </p>
      ) : null}
    </div>
  );
}
