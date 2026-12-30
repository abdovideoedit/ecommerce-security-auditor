"use client";

import { useEffect, useState } from "react";

type Scan = {
  id: string;
  status: string;
  scanner: string;
  scanner_version: string | null;
  error_code: string | null;
  error_message: string | null;
  stats: Record<string, unknown>;
  finished_at: string | null;
};

type Finding = {
  id: string;
  title: string;
  severity: string;
  confidence: number;
  owasp_category: string;
  asset: string;
  remediation: string;
};

const severityColour: Record<string, string> = {
  critical: "text-red-300",
  high: "text-red-300",
  medium: "text-amber-300",
  low: "text-emerald-300",
  informational: "text-slate-300",
};

export function ScanPanel({
  projectId,
  messages,
}: {
  projectId: string;
  messages: Record<string, string>;
}) {
  const t = (key: string) => messages[key] ?? key;
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load() {
    const [scans, list] = await Promise.all([
      fetch(`/api/proxy/projects/${projectId}/scans?limit=1`).then((r) => (r.ok ? r.json() : null)),
      fetch(`/api/proxy/projects/${projectId}/findings?limit=50`).then((r) => (r.ok ? r.json() : null)),
    ]);
    if (scans?.items?.length) setScan(scans.items[0]);
    if (list?.items) setFindings(list.items);
  }

  useEffect(() => {
    load().catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  async function start() {
    setBusy(true);
    setError("");
    const response = await fetch(`/api/proxy/projects/${projectId}/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: scanUrl(), scanner: "http-probe" }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      setBusy(false);
      setError(data?.error?.code === "unauthorized_target" ? t("scan.needAuth") : data?.error?.message ?? t("scan.failed"));
      return;
    }
    setScan(data);
    // the worker picks the job up within a few seconds
    for (let i = 0; i < 12; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 2500));
      const latest = await fetch(`/api/proxy/projects/${projectId}/scans?limit=1`).then((r) => (r.ok ? r.json() : null));
      if (latest?.items?.length) {
        setScan(latest.items[0]);
        if (["completed", "failed", "canceled"].includes(latest.items[0].status)) break;
      }
    }
    await load();
    setBusy(false);
  }

  function scanUrl() {
    const input = document.getElementById("scan-url") as HTMLInputElement | null;
    return input?.value ?? "";
  }

  return (
    <section className="card space-y-3">
      <h2 className="text-sm font-semibold">{t("scan.title")}</h2>
      <p className="text-xs text-slate-400">{t("scan.hint")}</p>
      <div className="flex flex-wrap gap-2">
        <input id="scan-url" className="input flex-1" placeholder="https://shop.example.com/" />
        <button className="btn" type="button" onClick={start} disabled={busy}>
          {t("scan.run")}
        </button>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      {scan && (
        <p className="text-xs text-slate-400">
          {t("scan.status")}: {scan.status} · {scan.scanner} {scan.scanner_version ?? ""}
          {scan.error_code ? ` · ${scan.error_code}` : ""}
        </p>
      )}
      {scan?.error_message && <p className="text-xs text-amber-300">{scan.error_message}</p>}
      {findings.length > 0 && (
        <ul className="space-y-2">
          {findings.map((finding) => (
            <li key={finding.id} className="rounded-lg border border-line p-3">
              <p className={`text-sm ${severityColour[finding.severity] ?? "text-slate-200"}`}>
                {finding.title}
              </p>
              <p className="text-xs text-slate-400">
                {finding.severity} · {finding.confidence}/100 · {finding.owasp_category}
              </p>
              <p className="mt-1 text-xs text-slate-400">{finding.remediation}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
