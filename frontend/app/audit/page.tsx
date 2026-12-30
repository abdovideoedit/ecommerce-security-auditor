import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { apiFetch, type AuditEntry, type Page } from "@/lib/api";
import { getDictionary, isLocale } from "@/lib/i18n";
import { Badge } from "@/components/Badge";

export const dynamic = "force-dynamic";

export default async function AuditPage() {
  if (!cookies().get("esa_token")?.value) redirect("/login");
  const locale = isLocale(cookies().get("esa_locale")?.value) ? cookies().get("esa_locale")!.value : "ar";
  const t = getDictionary(locale === "en" ? "en" : "ar");
  const entries = await apiFetch<Page<AuditEntry>>("/api/v1/audit?limit=100");

  return (
    <section className="card">
      <h1 className="mb-3 text-sm font-semibold">{t("audit.title")}</h1>
      <div className="overflow-x-auto">
        <table>
          <thead>
            <tr>
              <th>{t("audit.when")}</th>
              <th>{t("audit.action")}</th>
              <th>{t("audit.actor")}</th>
              <th>{t("audit.outcome")}</th>
            </tr>
          </thead>
          <tbody>
            {entries.items.map((entry) => (
              <tr key={entry.id}>
                <td className="whitespace-nowrap text-xs text-slate-400">
                  {new Date(entry.created_at).toLocaleString()}
                </td>
                <td>{entry.action}</td>
                <td className="text-slate-300">{entry.actor_email || "system"}</td>
                <td>
                  <Badge value={entry.outcome} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
