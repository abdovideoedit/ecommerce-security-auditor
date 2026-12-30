import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import Link from "next/link";
import { apiFetch, type Page, type Project } from "@/lib/api";
import { getDictionary, getMessages, isLocale } from "@/lib/i18n";
import { NewProjectForm } from "@/components/NewProjectForm";

export const dynamic = "force-dynamic";

export default async function ProjectsPage() {
  if (!cookies().get("esa_token")?.value) redirect("/login");
  const locale = isLocale(cookies().get("esa_locale")?.value) ? cookies().get("esa_locale")!.value : "ar";
  const t = getDictionary(locale === "en" ? "en" : "ar");
  const messages = getMessages(locale === "en" ? "en" : "ar");
  const projects = await apiFetch<Page<Project>>("/api/v1/projects?limit=100");

  return (
    <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
      <section className="card">
        <h1 className="mb-3 text-sm font-semibold">{t("projects.title")}</h1>
        {projects.items.length === 0 ? (
          <p className="text-sm text-slate-400">{t("projects.empty")}</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>{t("projects.name")}</th>
                <th>{t("dashboard.authorized")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {projects.items.map((project) => (
                <tr key={project.id}>
                  <td>{project.name}</td>
                  <td className="text-slate-300">{project.authorized_hostnames.join(", ") || t("common.none")}</td>
                  <td className="text-end">
                    <Link className="text-accent underline" href={`/projects/${project.id}`}>
                      {t("projects.open")}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <NewProjectForm messages={messages} />
    </div>
  );
}
