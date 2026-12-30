import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import Link from "next/link";
import { apiFetch, type Project } from "@/lib/api";
import { getDictionary, getMessages, isLocale } from "@/lib/i18n";
import { Badge } from "@/components/Badge";
import { AuthorizationForm } from "@/components/AuthorizationForm";
import { ScopeCheck } from "@/components/ScopeCheck";
import { AnalysisPanel } from "@/components/AnalysisPanel";
import { ScanPanel } from "@/components/ScanPanel";
import { ReportsPanel } from "@/components/ReportsPanel";

export const dynamic = "force-dynamic";

export default async function ProjectDetail({ params }: { params: { id: string; locale: string } }) {
  const locale = isLocale(params.locale) ? params.locale : "ar";
  if (!cookies().get("esa_token")?.value) redirect(`/${locale}/login`);
  const t = getDictionary(locale);
  const messages = getMessages(locale === "en" ? "en" : "ar");
  const project = await apiFetch<Project>(`/api/v1/projects/${params.id}`);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <Link className="text-xs text-slate-400 underline" href={`/${locale}/projects`}>
            {t("nav.projects")}
          </Link>
          <h1 className="text-xl font-semibold">{project.name}</h1>
          <p className="text-sm text-slate-400">{project.description}</p>
        </div>
        <Badge value={project.status} />
      </div>

      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <div className="space-y-6">
          <section className="card">
            <h2 className="mb-3 text-sm font-semibold">{t("project.authorization")}</h2>
            {project.authorizations.length === 0 ? (
              <p className="text-sm text-amber-300">{t("project.noauth")}</p>
            ) : (
              <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th>{t("project.status")}</th>
                    <th>{t("project.hostnames")}</th>
                    <th>{t("project.expires")}</th>
                  </tr>
                </thead>
                <tbody>
                  {project.authorizations.map((authorization) => (
                    <tr key={authorization.id}>
                      <td>
                        <Badge value={authorization.status} />
                      </td>
                      <td className="text-slate-300">{authorization.hostnames.join(", ")}</td>
                      <td className="text-xs text-slate-400">
                        {new Date(authorization.expires_at).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </section>

          <section className="card">
            <ScopeCheck projectId={project.id} messages={messages} />
          </section>

          <ScanPanel projectId={project.id} messages={messages} />

          <AnalysisPanel projectId={project.id} locale={locale} messages={messages} />

          <ReportsPanel projectId={project.id} locale={locale} messages={messages} />
        </div>

        <section className="card">
          <AuthorizationForm projectId={project.id} messages={messages} />
        </section>
      </div>
    </div>
  );
}
