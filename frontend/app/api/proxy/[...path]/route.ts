import { NextResponse } from "next/server";
import { cookies } from "next/headers";

const API_BASE = process.env.API_BASE_URL ?? "http://127.0.0.1:8000";

async function forward(request: Request, path: string[]) {
  const token = cookies().get("esa_token")?.value;
  if (!token) {
    return NextResponse.json({ error: { code: "unauthenticated", message: "sign in first" } }, { status: 401 });
  }
  const url = new URL(request.url);
  const target = `${API_BASE}/api/v1/${path.join("/")}${url.search}`;
  const body = request.method === "GET" || request.method === "DELETE" ? undefined : await request.text();
  const upstream = await fetch(target, {
    method: request.method,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body,
    cache: "no-store",
  });
  const text = await upstream.text();
  return new NextResponse(text, {
    status: upstream.status,
    headers: { "Content-Type": upstream.headers.get("content-type") ?? "application/json" },
  });
}

export async function GET(request: Request, { params }: { params: { path: string[] } }) {
  return forward(request, params.path);
}

export async function POST(request: Request, { params }: { params: { path: string[] } }) {
  return forward(request, params.path);
}

export async function PATCH(request: Request, { params }: { params: { path: string[] } }) {
  return forward(request, params.path);
}

export async function DELETE(request: Request, { params }: { params: { path: string[] } }) {
  return forward(request, params.path);
}
