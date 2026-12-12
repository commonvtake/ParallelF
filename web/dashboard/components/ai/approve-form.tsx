"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

import { bff, failureMessage } from "@/lib/api/browser";

/** Approves a validated report: its summary goes onto the incident's timeline, as the analyst. */
export function ApproveForm({ investigationId }: { investigationId: string }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const note = String(new FormData(event.currentTarget).get("note") ?? "").trim();
    setBusy(true);
    setError(undefined);
    try {
      const response = await bff(`ai/investigations/${investigationId}/approve`, "POST", { note });
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      router.refresh();
    } catch {
      setError("The dashboard server could not be reached.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="space-y-3">
      <label className="block text-sm font-medium text-slate-700">
        Analyst note (optional)
        <textarea
          name="note"
          rows={2}
          maxLength={2000}
          className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-normal"
        />
      </label>
      <button
        type="submit"
        disabled={busy}
        className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
      >
        Approve and add to the incident
      </button>
      {error ? (
        <p role="alert" className="rounded-md border border-rose-200 bg-rose-50 p-2 text-sm text-rose-900">
          {error}
        </p>
      ) : null}
    </form>
  );
}
