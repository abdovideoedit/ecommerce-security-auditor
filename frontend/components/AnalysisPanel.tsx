"use client";

import { useEffect, useState } from "react";

type Item = {
  finding_id: string;
  explanation: string;
  business_impact: string;
  remediation: string;
  priority: string;
  false_positive_likelihood: string;
};

type Run = {
  id: string;
  source: string;
  model_name: string;
  findings_analyzed: number;
  summary: string;
  executive_summary: string;
  note: string;
  items: Item[];
};

export function AnalysisPanel({
  projectId,
  locale,
  messages,
}: {
  projectId: string;
  locale: string;
  messages: Record<string, string>;
}) {
  const t = (key: string) => messages[key] ?? key;
  const [run, setRun] = useState<Run | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "error">("idle");
  const [error, setError] = useState<string>("");

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/proxy/projects/${projectId}/analysis`)
      .then(async (response) => {
        if (response.ok) {
          const data = await response.json();
          if (!cancelled) setRun(data);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  async function start() {
    setState("loading");
    setError("");
    const response = await fetch(`/api/proxy/projects/${projectId}/analysis`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ language: locale }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      setState("error");
      const code = data?.error?.code;
      setError(code === "conflict" ? t("analysis.none") : data?.error?.message ?? t("analysis.none"));
      return;
    }
    setRun(data);
    setState("idle");
  }

  return (
    <section className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{t("analysis.title")}</h2>
        <button className="btn" type="button" onClick={start} disabled={state === "loading"}>
          {t("analysis.run")}
        </button>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      {!run && !error && state !== "loading" && <p className="text-sm text-slate-400">{t("analysis.none")}</p>}
      {run && (
        <div className="space-y-3">
          <p className="text-xs text-slate-400">
            {t("analysis.source")}: {run.source === "model" ? run.model_name || "model" : t("analysis.template")} ·{" "}
            {run.findings_analyzed} {t("analysis.findings")}
          </p>
          <p className="text-sm text-slate-200">{run.executive_summary}</p>
          <ul className="space-y-2">
            {run.items.map((item) => (
              <li key={item.finding_id} className="rounded-lg border border-line p-3 text-sm">
                <p className="text-slate-200">{item.explanation}</p>
                <p className="mt-1 text-xs text-slate-400">
                  {t("analysis.priority")}: {item.priority} · {t("analysis.falsePositive")}:{" "}
                  {item.false_positive_likelihood}
                </p>
                <p className="mt-1 text-xs text-slate-400">{item.remediation}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
