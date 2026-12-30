"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export function AuthForm({ messages }: { messages: Record<string, string> }) {
  const t = (key: string) => messages[key] ?? key;
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const form = new FormData(event.currentTarget);
    const payload = Object.fromEntries(form.entries());
    const endpoint = mode === "login" ? "/api/session" : "/api/register";
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    setBusy(false);
    if (!response.ok || data.ok === false) {
      setError(data?.error === "invalid_api_input" ? t("login.error") : t("login.error"));
      return;
    }
    router.push("/");
    router.refresh();
  }

  return (
    <div className="mx-auto mt-10 w-full max-w-md">
      <div className="card">
        <h1 className="text-lg font-semibold">{mode === "login" ? t("login.title") : t("register.title")}</h1>
        <p className="mt-1 text-sm text-slate-400">{t("login.subtitle")}</p>
        <form className="mt-5 space-y-4" onSubmit={onSubmit}>
          {mode === "register" && (
            <div>
              <label className="label" htmlFor="organization_name">
                {t("register.title")}
              </label>
              <input className="input" id="organization_name" name="organization_name" required minLength={2} />
            </div>
          )}
          <div>
            <label className="label" htmlFor="email">
              {t("login.email")}
            </label>
            <input className="input" id="email" name="email" type="email" required autoComplete="username" />
          </div>
          <div>
            <label className="label" htmlFor="password">
              {t("login.password")}
            </label>
            <input
              className="input"
              id="password"
              name="password"
              type="password"
              required
              minLength={mode === "register" ? 12 : 1}
              autoComplete={mode === "register" ? "new-password" : "current-password"}
            />
          </div>
          {error && <p className="text-sm text-red-400">{error}</p>}
          <button className="btn w-full" type="submit" disabled={busy}>
            {mode === "login" ? t("login.submit") : t("register.submit")}
          </button>
        </form>
        <button
          className="mt-4 text-xs text-slate-400 underline"
          type="button"
          onClick={() => {
            setMode(mode === "login" ? "register" : "login");
            setError(null);
          }}
        >
          {mode === "login" ? t("register.title") : t("login.title")}
        </button>
      </div>
    </div>
  );
}
