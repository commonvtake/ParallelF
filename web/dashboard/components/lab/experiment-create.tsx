"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

import { bff, failureMessage } from "@/lib/api/browser";
import type { LabExperiment, LabExperimentCreate } from "@/lib/api/types";
import { TECHNIQUES } from "@/lib/lab";

const FIELD = "mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-normal";

interface Props {
  targets: readonly { id: string; title: string }[];
  environments: readonly { id: string; name: string }[];
}

/** Records a hypothesis and method before the work starts. */
export function ExperimentCreate({ targets, environments }: Props) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body: LabExperimentCreate = {
      title: String(data.get("title") ?? "").trim(),
      technique: String(data.get("technique")) as LabExperimentCreate["technique"],
      hypothesis: String(data.get("hypothesis") ?? "").trim(),
      method: String(data.get("method") ?? "").trim(),
    };
    const target = String(data.get("target_id") ?? "");
    const env = String(data.get("environment_id") ?? "");
    if (target) body.target_id = target;
    if (env) body.environment_id = env;
    setBusy(true);
    setError(undefined);
    try {
      const response = await bff("lab/experiments", "POST", body);
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      const x = (await response.json()) as LabExperiment;
      router.push(`/lab/research/${x.id}`);
    } catch {
      setError("The dashboard server could not be reached.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="grid gap-3 sm:grid-cols-2">
      <label className="block text-sm font-medium text-slate-700 sm:col-span-2">
        Title
        <input name="title" required minLength={3} maxLength={200} className={FIELD} />
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Technique
        <select name="technique" defaultValue="mitigation-test" className={FIELD}>
          {TECHNIQUES.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Target
        <select name="target_id" defaultValue="" className={FIELD}>
          <option value="">None</option>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.id} — {t.title}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Environment
        <select name="environment_id" defaultValue="" className={FIELD}>
          <option value="">None</option>
          {environments.map((e) => (
            <option key={e.id} value={e.id}>
              {e.name}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium text-slate-700 sm:col-span-2">
        Hypothesis
        <textarea name="hypothesis" required rows={2} maxLength={5000} className={FIELD} />
      </label>
      <label className="block text-sm font-medium text-slate-700 sm:col-span-2">
        Method
        <textarea name="method" required rows={2} maxLength={5000} className={FIELD} />
      </label>
      <div>
        <button
          type="submit"
          disabled={busy}
          className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
        >
          Record experiment
        </button>
      </div>
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 p-2 text-sm text-rose-900 sm:col-span-2"
        >
          {error}
        </p>
      ) : null}
    </form>
  );
}
