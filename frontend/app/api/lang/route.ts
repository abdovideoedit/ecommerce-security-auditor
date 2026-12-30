import { NextResponse } from "next/server";
import { publicUrl } from "@/lib/redirect";

/**
 * Language switch.
 *
 * A GET link rather than a form POST: the POST worked at the HTTP level but the browser
 * kept the previous cookie, so the UI never changed. A plain link is applied reliably.
 */
function switchTo(locale: string, request: Request, next: string) {
  const value = locale === "en" ? "en" : "ar";
  const response = NextResponse.redirect(publicUrl(request, next), { status: 303 });
  response.cookies.set("esa_locale", value, { sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 365 });
  return response;
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const locale = url.searchParams.get("locale") ?? "ar";
  const next = url.searchParams.get("next") ?? "/";
  return switchTo(locale, request, next);
}

export async function POST(request: Request) {
  const form = await request.formData();
  return switchTo(String(form.get("locale") ?? "ar"), request, String(form.get("next") ?? "/"));
}
