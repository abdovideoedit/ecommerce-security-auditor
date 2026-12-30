import type { Metadata } from "next";
import { cookies } from "next/headers";
import "../globals.css";
import { dir, getDictionary, isLocale, type Locale } from "@/lib/i18n";
import { Nav } from "@/components/Nav";

export const metadata: Metadata = {
  title: "E-Commerce Security Auditor",
  description: "Authorised security assessment platform for e-commerce systems",
};

export default function LocaleLayout({
  children,
  params,
}: {
  children: React.ReactNode;
  params: { locale: string };
}) {
  const locale: Locale = isLocale(params.locale) ? params.locale : "ar";
  const t = getDictionary(locale);
  const authenticated = Boolean(cookies().get("esa_token")?.value);

  return (
    <html lang={locale} dir={dir(locale)}>
      <body className="min-h-screen overflow-x-hidden bg-ink">
        <Nav locale={locale} t={t} authenticated={authenticated} />
        <main className="mx-auto w-full max-w-6xl px-4 py-6">{children}</main>
        <footer className="mx-auto w-full max-w-6xl px-4 pb-8 text-xs text-slate-500">{t("footer.release")}</footer>
      </body>
    </html>
  );
}
