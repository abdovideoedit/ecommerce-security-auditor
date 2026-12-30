"use client";

import { useEffect, useState } from "react";

type Report = {
  id: string;
  project_id: string;
  scan_job_id: string | null;
  format: "json" | "html" | "pdf";
  sha256: string;
  created_at: string;
};

const FORMATS: Report["format"][] = ["pdf", "html", "json"];

export function ReportsPanel({
  projectId,
  locale,
  messages,
}: {
  projectId: string;
  locale: string;
  messages: Record<string, string>;
}) {
  const t = (key: string) => messages[key] ?? key;
  const [reports, setReports] = useState<Report[]>([]);
  const [busy, setBusy] = useState<string>("");
  const [error, setError] = useState<string>("");

  async function load() {
    const response = await fetch(`/api/proxy/projects/${projectId}/reports`);
    if (response.ok) setReports(await response.json());
  }

  useEffect(() => {
    load().catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  async function generate(format: Report["format"]) {
    setBusy(format);
    setError("");
    try {
      const response = await fetch(`/api/proxy/projects/${projectId}/reports`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ format, language: locale === "en" ? "en" : "ar" }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        setError(body?.error?.message ?? t("reports.failed"));
      } else {
        await load();
      }
    } catch {
      setError(t("reports.failed"));
    } finally {
      setBusy("");
    }
  }

  return (
    <section className="card">
      <h2 className="mb-3 text-sm font-semibold">{t("reports.title")}</h2>
      <p className="mb-3 text-xs text-slate-400">{t("reports.hint")}</p>
      <div className="mb-4 flex flex-wrap gap-2">
        {FORMATS.map((format) => (
          <button
            key={format}
            className="btn btn-ghost text-xs"
            disabled={busy !== ""}
            onClick={() => generate(format)}
          >
            {busy === format ? t("reports.working") : `${t("reports.generate")} ${format.toUpperCase()}`}
          </button>
        ))}
      </div>
      {error ? <p className="mb-3 text-xs text-rose-300">{error}</p> : null}
      {reports.length === 0 ? (
        <p className="text-sm text-slate-400">{t("reports.none")}</p>
      ) : (
        <div className="overflow-x-auto">
          <table>
            <thead>
              <tr>
                <th>{t("reports.format")}</th>
                <th>{t("reports.created")}</th>
                <th>{t("reports.checksum")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {reports.map((report) => (
                <tr key={report.id}>
                  <td className="uppercase text-slate-300">{report.format}</td>
                  <td className="whitespace-nowrap text-xs text-slate-400">
                    {new Date(report.created_at).toLocaleString(locale === "en" ? "en-GB" : "ar-EG", {
                      day: "2-digit",
                      month: "2-digit",
                      hour: "2-digit",
                      minute: "2-digit",
                    })}
                  </td>
                  <td className="whitespace-nowrap font-mono text-[10px] text-slate-500">{report.sha256.slice(0, 8)}…</td>
                  <td>
                    <a
                      className="text-xs text-sky-300 underline"
                      href={`/api/proxy/projects/${projectId}/reports/${report.id}/download`}
                    >
                      {t("reports.download")}
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
