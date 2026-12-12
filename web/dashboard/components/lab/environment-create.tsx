"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

import { bff, failureMessage } from "@/lib/api/browser";
import type { LabEnvironment, LabEnvironmentCreate, Project } from "@/lib/api/types";
import { ENVIRONMENT_NAME } from "@/lib/lab";

const FIELD = "mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-normal";
const TTLS = [
  { seconds: 1800, label: "30 minutes" },
  { seconds: 3600, label: "1 hour" },
  { seconds: 14400, label: "4 hours" },
  { seconds: 28800, label: "8 hours" },
  { seconds: 86400, label: "24 hours" },
] as const;

/** Starts an isolated lab environment; the API refuses while no sensor is healthy. */
export function EnvironmentCreate({ projects }: { projects: readonly Pick<Project, "id" | "name">[] }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  if (projects.length === 0) {
    return <p className="text-sm text-slate-600">Create a project in Settings first.</p>;
  }

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body: LabEnvironmentCreate = {
      name: String(data.get("name") ?? "").trim(),
      project_id: String(data.get("project_id") ?? ""),
      profile: "isolated-vm",
      ttl_seconds: Number(data.get("ttl_seconds") ?? 14400),
    };
    if (!ENVIRONMENT_NAME.test(body.name)) {
      setError("Use 3–24 lowercase letters, digits or hyphens, starting with a letter.");
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const response = await bff("lab/environments", "POST", body);
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      const env = (await response.json()) as LabEnvironment;
      router.push(`/lab/environments/${env.id}`);
    } catch {
      setError("The dashboard server could not be reached.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="grid gap-3 sm:grid-cols-3">
      <label className="block text-sm font-medium text-slate-700">
        Name
        <input
          name="name"
          required
          pattern={ENVIRONMENT_NAME.source}
          placeholder="fuzz-01"
          className={FIELD}
        />
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Project
        <select name="project_id" className={FIELD}>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium text-slate-700">
        Lifetime
        <select name="ttl_seconds" defaultValue={14400} className={FIELD}>
          {TTLS.map((t) => (
            <option key={t.seconds} value={t.seconds}>
              {t.label}
            </option>
          ))}
        </select>
      </label>
      <div>
        <button
          type="submit"
          disabled={busy}
          className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
        >
          Start environment
        </button>
      </div>
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 p-2 text-sm text-rose-900 sm:col-span-3"
        >
          {error}
        </p>
      ) : null}
    </form>
  );
}
