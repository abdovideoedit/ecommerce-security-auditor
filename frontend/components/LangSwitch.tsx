"use client";

/**
 * Language switch.
 *
 * A plain link is intercepted by Next's client router, which fetches the route as RSC
 * data and never applies the Set-Cookie from the redirect, so the page keeps its old
 * language. Forcing a document navigation makes the cookie land.
 */
export function LangSwitch({ locale, label }: { locale: "ar" | "en"; label: string }) {
  const target = locale === "ar" ? "en" : "ar";
  return (
    <button
      className="btn-ghost"
      type="button"
      onClick={() => {
        window.location.assign(`/api/lang?locale=${target}&next=/`);
      }}
    >
      {label}
    </button>
  );
}
