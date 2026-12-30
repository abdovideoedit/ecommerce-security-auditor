"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export function AuthorizationForm({ projectId, messages }: { projectId: string; messages: Record<string, string> }) {
  const t = (key: string) => messages[key] ?? key;
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const days = Number(form.get("days") ?? 30);
    const expires = new Date(Date.now() + days * 86400000).toISOString();
    setBusy(true);
    setError(null);
    const response = await fetch(`/api/proxy/projects/${projectId}/authorizations`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        evidence_type: "document",
        evidence_ref: form.get("evidence_ref"),
        evidence_text: form.get("evidence_text") ?? "",
        granted_by: form.get("granted_by"),
        expires_at: expires,
        domains: [{ hostname: String(form.get("hostname") ?? "").trim().toLowerCase(), include_subdomains: false }],
      }),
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
    <form className="space-y-3" onSubmit={onSubmit}>
      <h3 className="text-sm font-semibold">{t("project.addauth")}</h3>
      <div>
        <label className="label" htmlFor="hostname">
          {t("project.hostname")}
        </label>
        <input className="input" id="hostname" name="hostname" required placeholder="shop.example.com" />
      </div>
      <div>
        <label className="label" htmlFor="evidence_ref">
          {t("project.evidence")}
        </label>
        <input className="input" id="evidence_ref" name="evidence_ref" required placeholder="SOW-2026-14" />
      </div>
      <div>
        <label className="label" htmlFor="granted_by">
          {t("project.grantedby")}
        </label>
        <input className="input" id="granted_by" name="granted_by" required placeholder="security@client.example" />
      </div>
      <div>
        <label className="label" htmlFor="days">
          {t("project.expirydays")}
        </label>
        <input className="input" id="days" name="days" type="number" min={1} max={365} defaultValue={30} />
      </div>
      <div>
        <label className="label" htmlFor="evidence_text">
          {t("project.evidence")}
        </label>
        <textarea className="input" id="evidence_text" name="evidence_text" rows={3} />
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <button className="btn" type="submit" disabled={busy}>
        {t("common.save")}
      </button>
    </form>
  );
}
