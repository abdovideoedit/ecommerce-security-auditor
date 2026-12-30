import { NextResponse } from "next/server";
import { publicUrl } from "@/lib/redirect";

export async function POST(request: Request) {
  const response = NextResponse.redirect(publicUrl(request, "/login"), { status: 303 });
  response.cookies.delete("esa_token");
  return response;
}
