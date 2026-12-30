import { NextResponse } from "next/server";
import { publicUrl } from "@/lib/redirect";

export async function POST(request: Request) {
  const form = await request.formData();
  const locale = form.get("locale") === "en" ? "en" : "ar";
  const next = (form.get("next") as string) || "/";
  const response = NextResponse.redirect(publicUrl(request, next), { status: 303 });
  response.cookies.set("esa_locale", locale, { sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 365 });
  return response;
}
