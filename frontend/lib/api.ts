import { cookies } from "next/headers";

const API_BASE = process.env.API_BASE_URL ?? "http://127.0.0.1:8000";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = cookies().get("esa_token")?.value;
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init.headers ?? {}),
    },
  });
  const text = await response.text();
  const body = text ? JSON.parse(text) : null;
  if (!response.ok) {
    const error = body?.error ?? {};
    throw new ApiError(response.status, error.code ?? "unknown", error.message ?? "request failed");
  }
  return body as T;
}

export type Project = {
  id: string;
  name: string;
  description: string;
  status: string;
  created_at: string;
  authorized_hostnames: string[];
  scan_count: number;
  authorizations: { id: string; status: string; expires_at: string; hostnames: string[] }[];
};

export type AuditEntry = {
  id: string;
  actor_email: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  created_at: string;
};

export type Page<T> = { items: T[]; total: number; limit: number; offset: number };
