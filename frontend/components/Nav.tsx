import Link from "next/link";

export function Nav({
  locale,
  t,
  authenticated,
}: {
  locale: "ar" | "en";
  t: (key: string) => string;
  authenticated: boolean;
}) {
  return (
    <header className="border-b border-line bg-surface/60">
      <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center gap-4 px-4 py-3">
        <Link href="/" className="text-sm font-semibold text-white">
          {t("app.name")}
        </Link>
        {authenticated && (
          <nav className="flex flex-wrap items-center gap-3 text-sm text-slate-300">
            <Link href="/" className="hover:text-white">
              {t("nav.dashboard")}
            </Link>
            <Link href="/projects" className="hover:text-white">
              {t("nav.projects")}
            </Link>
            <Link href="/audit" className="hover:text-white">
              {t("nav.audit")}
            </Link>
          </nav>
        )}
        <div className="ms-auto flex items-center gap-3 text-sm">
          <form action="/api/lang" method="post">
            <input type="hidden" name="locale" value={locale === "ar" ? "en" : "ar"} />
            <input type="hidden" name="next" value="/" />
            <button className="btn-ghost" type="submit">
              {t("lang.switch")}
            </button>
          </form>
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
