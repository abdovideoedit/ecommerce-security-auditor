import Link from "next/link";
import { LangSwitch } from "@/components/LangSwitch";

export function Nav({
  locale,
  t,
  authenticated,
}: {
  locale: "ar" | "en";
  t: (key: string) => string;
  authenticated: boolean;
}) {
  const base = `/${locale}`;
  return (
    <header className="border-b border-line bg-surface/60">
      <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center gap-3 px-4 py-3">
        <Link href={base} className="text-sm font-semibold text-white">
          {t("app.name")}
        </Link>
        {authenticated && (
          <nav className="flex flex-wrap items-center gap-3 text-sm text-slate-300">
            <Link href={base} className="hover:text-white">
              {t("nav.dashboard")}
            </Link>
            <Link href={`${base}/projects`} className="hover:text-white">
              {t("nav.projects")}
            </Link>
            <Link href={`${base}/audit`} className="hover:text-white">
              {t("nav.audit")}
            </Link>
          </nav>
        )}
        <div className="ms-auto flex items-center gap-3 text-sm">
          <LangSwitch locale={locale} label={t("lang.switch")} />
          {authenticated && (
            <form action="/api/logout" method="post">
              <button className="btn-ghost" type="submit">
                {t("nav.logout")}
              </button>
            </form>
          )}
        </div>
      </div>
    </header>
  );
}
