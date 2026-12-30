"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export function NewProjectForm({ messages }: { messages: Record<string, string> }) {
  const t = (key: string) => messages[key] ?? key;
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError(null);
    const response = await fetch("/api/proxy/projects", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: form.get("name"), description: form.get("description") ?? "" }),
    });
    const data = await response.json().catch(() => ({}));
    setBusy(false);
    if (!response.ok) {
      setError(data?.error?.message ?? "failed");
      return;
    }
    router.refresh();
  }

  return (
    <form className="card space-y-3" onSubmit={onSubmit}>
      <h2 className="text-sm font-semibold">{t("projects.new")}</h2>
      <div>
        <label className="label" htmlFor="name">
          {t("projects.name")}
        </label>
        <input className="input" id="name" name="name" required minLength={2} />
      </div>
      <div>
        <label className="label" htmlFor="description">
          {t("projects.description")}
        </label>
        <input className="input" id="description" name="description" />
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <button className="btn" type="submit" disabled={busy}>
        {t("projects.create")}
      </button>
    </form>
  );
}
