"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

/**
 * The language is the first path segment, so switching is a normal link to the same page
 * in the other locale. No cookie, no redirect, nothing for the router to swallow.
 */
export function LangSwitch({ locale, label }: { locale: "ar" | "en"; label: string }) {
  const pathname = usePathname() || `/${locale}`;
  const target = locale === "ar" ? "en" : "ar";
  const rest = pathname.replace(/^\/(ar|en)/, "");
  return (
    <Link className="btn-ghost" href={`/${target}${rest || ""}`} prefetch={false}>
      {label}
    </Link>
  );
}
