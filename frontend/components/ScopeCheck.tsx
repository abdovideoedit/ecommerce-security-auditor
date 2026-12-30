"use client";

import { useState } from "react";

type Result = {
  allowed: boolean;
  hostname?: string | null;
  matched_scope?: string | null;
  reason?: string | null;
  resolved_ips?: string[];
};

export function ScopeCheck({ projectId, messages }: { projectId: string; messages: Record<string, string> }) {
  const t = (key: string) => messages[key] ?? key;
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    const response = await fetch(`/api/proxy/projects/${projectId}/scope/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: form.get("url") }),
    });
    const data = await response.json().catch(() => null);
    setBusy(false);
    setResult(data);
  }

  return (
    <div className="space-y-3">
      <h3 className="text-sm font-semibold">{t("project.scopecheck")}</h3>
      <p className="text-xs text-slate-400">{t("project.scopecheck.hint")}</p>
      <form className="flex flex-wrap gap-2" onSubmit={onSubmit}>
        <input className="input flex-1" name="url" required placeholder="https://shop.example.com/cart" />
        <button className="btn" type="submit" disabled={busy}>
          {t("project.check")}
        </button>
      </form>
      {result && (
        <div className={`rounded-lg border p-3 text-sm ${result.allowed ? "border-low/40 bg-low/10" : "border-critical/40 bg-critical/10"}`}>
          <p className="font-medium">
            {result.allowed ? t("project.allowed") : t("project.denied")}
            {result.reason ? ` · ${result.reason}` : ""}
          </p>
          {result.hostname && <p className="text-xs text-slate-300">{result.hostname}</p>}
          {result.resolved_ips && result.resolved_ips.length > 0 && (
            <p className="text-xs text-slate-400">{result.resolved_ips.join(", ")}</p>
          )}
        </div>
      )}
    </div>
  );
}
