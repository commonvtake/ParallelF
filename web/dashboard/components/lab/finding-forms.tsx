"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

import { bff, failureMessage } from "@/lib/api/browser";
import type { LabExperimentUpdate, LabFinding, LabFindingCreate, LabFindingUpdate } from "@/lib/api/types";
import { nextFindingStatus } from "@/lib/lab";
import { SEVERITIES } from "@/lib/netguard";

const FIELD = "mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-normal";
const BUTTON =
  "rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50";

function useSubmit() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  async function send(path: string, method: string, body: unknown, form?: HTMLFormElement): Promise<void> {
    setBusy(true);
    setError(undefined);
    try {
      const response = await bff(path, method, body);
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      form?.reset();
      router.refresh();
    } catch {
      setError("The dashboard server could not be reached.");
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, send };
}

function Failure({ error }: { error?: string }) {
  return error ? (
    <p role="alert" className="rounded-md border border-rose-200 bg-rose-50 p-2 text-sm text-rose-900">
      {error}
    </p>
  ) : null;
}

const text = (data: FormData, key: string) => String(data.get(key) ?? "").trim();

/** Records a finding under an experiment. */
export function FindingCreate({ experimentId }: { experimentId: string }) {
  const { busy, error, send } = useSubmit();
  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const body: LabFindingCreate = {
      title: text(data, "title"),
      severity: text(data, "severity") as LabFindingCreate["severity"],
      description: text(data, "description"),
    };
    if (text(data, "cwe")) body.cwe = text(data, "cwe");
    void send(`lab/experiments/${experimentId}/findings`, "POST", body, form);
  }
  return (
    <form onSubmit={submit} className="grid gap-3 sm:grid-cols-4">
      <label className="block text-sm font-medium text-slate-700 sm:col-span-2">
        Finding
        <input name="title" required minLength={3} maxLength={200} className={FIELD} />
      </label>
      <label className="block text-sm font-medium text-slate-700">
        CWE
        <input name="cwe" placeholder="CWE-121" pattern="CWE-[0-9]{1,4}" className={FIELD} />
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Severity
        <select name="severity" defaultValue="medium" className={FIELD}>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium text-slate-700 sm:col-span-4">
        Description
        <textarea name="description" required rows={2} maxLength={10000} className={FIELD} />
      </label>
      <div>
        <button type="submit" disabled={busy} className={BUTTON}>
          Record finding
        </button>
      </div>
      <div className="sm:col-span-4">
        <Failure error={error} />
      </div>
    </form>
  );
}

/** Moves a finding forward: open → mitigated → verified, each with its evidence. */
export function FindingAdvance({ finding }: { finding: Pick<LabFinding, "id" | "title" | "status"> }) {
  const { busy, error, send } = useSubmit();
  const next = nextFindingStatus(finding.status);
  if (!next) return null;
  const field = next === "mitigated" ? "mitigation" : "verification";
  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const body: LabFindingUpdate = {
      status: next ?? "mitigated",
      [field]: text(new FormData(event.currentTarget), field),
    };
    void send(`lab/findings/${finding.id}`, "PATCH", body);
  }
  return (
    <form onSubmit={submit} className="mt-2 space-y-2">
      <label className="block text-xs font-medium text-slate-700">
        {next === "mitigated" ? "How it is mitigated" : "How the mitigation was verified"}
        <textarea
          name={field}
          required
          rows={2}
          maxLength={10000}
          aria-label={`${field} for ${finding.title}`}
          className={FIELD}
        />
      </label>
      <button type="submit" disabled={busy} className={BUTTON}>
        Mark {next}
      </button>
      <Failure error={error} />
    </form>
  );
}

/** Records observations and the result, then closes the experiment. */
export function ExperimentConclude({ experimentId }: { experimentId: string }) {
  const { busy, error, send } = useSubmit();
  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body: LabExperimentUpdate = {
      observations: text(data, "observations"),
      result: text(data, "result"),
      status: "concluded",
    };
    void send(`lab/experiments/${experimentId}`, "PATCH", body);
  }
  return (
    <form onSubmit={submit} className="space-y-3">
      <label className="block text-sm font-medium text-slate-700">
        Observations
        <textarea name="observations" required rows={3} maxLength={10000} className={FIELD} />
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Result
        <textarea name="result" required rows={2} maxLength={5000} className={FIELD} />
      </label>
      <button type="submit" disabled={busy} className={BUTTON}>
        Conclude experiment
      </button>
      <Failure error={error} />
    </form>
  );
}
