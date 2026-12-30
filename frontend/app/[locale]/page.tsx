import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import Link from "next/link";
import { apiFetch, type AuditEntry, type Page, type Project } from "@/lib/api";
import { getDictionary, isLocale } from "@/lib/i18n";
import { Badge } from "@/components/Badge";

export const dynamic = "force-dynamic";

export default async function Dashboard({ params }: { params: { locale: string } }) {
  if (!cookies().get("esa_token")?.value) {
    redirect(`/${isLocale(params.locale) ? params.locale : "ar"}/login`);
  }
  const locale = isLocale(params.locale) ? params.locale : "ar";
  const t = getDictionary(locale);

  const [projects, audit] = await Promise.all([
    apiFetch<Page<Project>>("/api/v1/projects?limit=100"),
    apiFetch<Page<AuditEntry>>("/api/v1/audit?limit=8"),
  ]);

  const hostnames = new Set(projects.items.flatMap((p) => p.authorized_hostnames));
  const scans = projects.items.reduce((sum, p) => sum + p.scan_count, 0);

  const stats = [
    { label: t("dashboard.projects"), value: projects.total },
    { label: t("dashboard.authorized"), value: hostnames.size },
    { label: t("dashboard.scans"), value: scans },
    { label: t("dashboard.findings"), value: 0 },
  ];

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-semibold">{t("nav.dashboard")}</h1>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {stats.map((stat) => (
          <div className="card" key={stat.label}>
            <p className="text-xs text-slate-400">{stat.label}</p>
            <p className="mt-2 text-2xl font-semibold">{stat.value}</p>
          </div>
        ))}
      </div>

      <section className="card">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold">{t("nav.projects")}</h2>
          <Link className="btn" href={`/${locale}/projects`}>
            {t("projects.new")}
          </Link>
        </div>
        {projects.items.length === 0 ? (
          <p className="text-sm text-slate-400">{t("dashboard.empty")}</p>
        ) : (
          <div className="overflow-x-auto"><table>
            <thead>
              <tr>
                <th>{t("projects.name")}</th>
                <th>{t("dashboard.authorized")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {projects.items.slice(0, 6).map((project) => (
                <tr key={project.id}>
                  <td>{project.name}</td>
                  <td className="text-slate-300">{project.authorized_hostnames.join(", ") || t("common.none")}</td>
                  <td className="text-end">
                    <Link className="text-accent underline" href={`/${locale}/projects/${project.id}`}>
                      {t("projects.open")}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </section>

      <section className="card">
        <h2 className="mb-3 text-sm font-semibold">{t("dashboard.recent")}</h2>
        <div className="overflow-x-auto"><table>
          <tbody>
            {audit.items.map((entry) => (
              <tr key={entry.id}>
                <td className="text-slate-300">{entry.action}</td>
                <td className="text-slate-400">{entry.actor_email || "system"}</td>
                <td>
                  <Badge value={entry.outcome} />
                </td>
                <td className="text-xs text-slate-500">{new Date(entry.created_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
      </section>
    </div>
  );
}
