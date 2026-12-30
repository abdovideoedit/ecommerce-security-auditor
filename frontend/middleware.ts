import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const LOCALES = ["ar", "en"];
const DEFAULT_LOCALE = "ar";

/**
 * Every page lives under /ar or /en, so the language is part of the URL rather than a
 * cookie round-trip. A bare path is redirected to the stored preference once.
 */
export function middleware(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  const first = pathname.split("/")[1];
  if (LOCALES.includes(first)) {
    return NextResponse.next();
  }
  const cookieLocale = request.cookies.get("esa_locale")?.value;
  const locale = cookieLocale && LOCALES.includes(cookieLocale) ? cookieLocale : DEFAULT_LOCALE;
  const url = request.nextUrl.clone();
  url.pathname = `/${locale}${pathname === "/" ? "" : pathname}`;
  url.search = search;
  return NextResponse.redirect(url);
}

export const config = {
  matcher: ["/((?!api|_next/static|_next/image|favicon.ico).*)"],
};
