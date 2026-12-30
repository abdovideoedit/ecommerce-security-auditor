import { NextResponse } from "next/server";

const API_BASE = process.env.API_BASE_URL ?? "http://127.0.0.1:8000";

export async function POST(request: Request) {
  const body = await request.json().catch(() => null);
  if (!body?.email || !body?.password || !body?.organization_name) {
    return NextResponse.json({ ok: false, error: "invalid_api_input" }, { status: 422 });
  }
  const upstream = await fetch(`${API_BASE}/api/v1/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await upstream.json().catch(() => null);
  if (!upstream.ok) {
    return NextResponse.json(
      { ok: false, error: data?.error?.code ?? "invalid_api_input", detail: data?.error?.detail ?? {} },
      { status: upstream.status },
    );
  }
  const login = await fetch(`${API_BASE}/api/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: body.email, password: body.password }),
  });
  const session = await login.json().catch(() => null);
  const response = NextResponse.json({ ok: true, session: login.ok }, { status: 201 });
  if (login.ok && session?.access_token) {
    response.cookies.set("esa_token", session.access_token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: 60 * 60 * 12,
    });
  }
  return response;
}
