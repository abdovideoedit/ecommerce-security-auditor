/**
 * Build an absolute URL from the browser's point of view.
 *
 * Behind Render's proxy the request URL is the internal host (localhost:3000), so a
 * redirect built from request.url sends the user to a host that does not exist. Prefer
 * the forwarded headers the proxy sets.
 */
export function publicUrl(request: Request, path: string): string {
  const forwardedHost = request.headers.get("x-forwarded-host");
  const proto = request.headers.get("x-forwarded-proto") ?? "https";
  if (forwardedHost) {
    return `${proto}://${forwardedHost}${path}`;
  }
  return new URL(path, request.url).toString();
}
