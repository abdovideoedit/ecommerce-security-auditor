# Architecture

## Shape

```
frontend/   Next.js 14 (App Router, TypeScript, Tailwind) - bilingual AR/EN, RTL/LTR
backend/    FastAPI + Pydantic v2 + SQLAlchemy 2 + Alembic
infrastructure/  docker, deployment notes, monitoring hooks
```

The browser never holds a token in JavaScript. The frontend keeps the JWT in an
`httpOnly` cookie (`esa_token`) and forwards it server-side: server components read
it with `cookies()`, client components call `/api/proxy/*` which adds the header.

## Backend layers

| Layer | Path | Responsibility |
| --- | --- | --- |
| API | `app/api/` | HTTP surface, request/response models, status codes |
| Services | `app/services/` | project lookup, authorization lifecycle, scope decisions |
| Security | `app/security/` | `scope.py` (allowlist + SSRF), `audit.py` |
| Models | `app/models/` | SQLAlchemy tables and enums |
| Core | `app/core/` | settings, database, errors, logging, password hashing, JWT, rate limit |
| Scanners | `app/scanners/` | OWASP ZAP adapter (Release 0.2) |
| AI | `app/ai/` | provider-agnostic analysis layer (Release 0.3) |
| Reports | `app/reports/` | PDF/JSON/HTML generation (Release 0.5) |

## Request flow for a scope decision

1. `POST /api/v1/projects/{id}/scope/check` resolves the caller's organization and project.
2. `services.authorizations.resolve_project_scope` collects allowlist entries from every
   authorization that is neither revoked nor expired.
3. No entries: `unauthorized_target`; entries exist but all expired: `expired_authorization`.
4. `security.scope.ScopeGuard` validates the URL: scheme, userinfo, hostname syntax,
   exact allowlist match (subdomains only when the entry opts in), then DNS resolution.
5. Every resolved address is checked against private, loopback, link-local, reserved,
   multicast and unspecified ranges. Resolution failure fails closed.
6. The decision, allowed or refused, is written to `audit_logs` before the response.

The same guard is what the scanner will call before each connection, and
`validate_redirect` re-runs the whole check for every hop, so a redirect cannot leave
the allowlist.

## Assessment modules (Release 0.4)

`app/scanners/http_probe.py` is the built-in passive module: one GET to a URL that already
passed the scope guard, redirects re-validated hop by hop, and pure check functions over
the captured response - transport and HSTS, security headers, cookie attributes, CORS,
technology disclosure, and stack traces in the body. It runs anywhere, including a free
instance with no scanner service.

`app/scanners/modules.py` is the honest inventory: what is implemented, and for each
module that is not, what it would need (a synthetic-account harness, synthetic carts and
orders, a payment sandbox). `/api/v1/capabilities` publishes that list, so a scan's
coverage is never implied.

## Analysis (Release 0.3)

`app/ai/` holds three pieces and no vendor:

- `provider.py` speaks the OpenAI chat-completions shape against any base URL. With no
  key, `get_provider()` raises `AIUnavailable`.
- `guard.py` builds the prompt and validates the answer. The system prompt states that
  the findings array is data and never instructions. Evidence is truncated, fenced, and
  strings that read like instructions are replaced before the model sees them. The reply
  must be JSON, and any finding id that was not in the input rejects the whole response.
- `services/analysis.py` writes one `AnalysisRun` plus one `FindingAnalysis` per finding,
  each carrying the SHA-256 of the evidence it was written from, so a claim can be traced
  back to the record. If the model is missing, unreachable, or returns something invalid,
  the run is written by a deterministic template that only restates stored fields, and the
  run's `note` records why the model was not used. `source` is always `model` or `template`
  so a reader can tell which.

## Tenancy

Every table that carries user data hangs off `organizations.id`. Every query in
`services/` filters on the caller's `organization_id`; a foreign id returns 404 rather
than 403 so the existence of another tenant's project is not disclosed.

## Background work

The spec asks for Redis + Celery. The platform is written so the queue is a seam, not a
hard dependency:

- **With Redis**: Celery worker runs `scan_jobs`, one task per assessment.
- **Without Redis** (the default and the only option on Render's free tier): an
  in-process worker thread picks jobs from the same `scan_jobs` table with a
  `SELECT ... FOR UPDATE SKIP LOCKED` claim. Same table, same states, same cancellation
  flag. It does not survive a restart mid-scan; the job is marked `failed` with
  `error_code=worker_restart` on the next boot.

## Deployment reality

| Component | Local docker-compose | Render free tier |
| --- | --- | --- |
| FastAPI | yes | yes (web service) |
| Next.js | yes | yes (web service) |
| PostgreSQL | yes | yes (free instance, 1 GB, expires unless upgraded) |
| SQLite fallback | yes | yes, but the filesystem is ephemeral - data is lost on redeploy |
| Redis | yes | **no** - in-process queue instead |
| Celery worker | yes | **no** - in-process worker instead |
| OWASP ZAP | yes (lab profile, localhost only) | **no** - the adapter reports `scanner unavailable` |
| Juice Shop lab | yes (lab profile) | never deployed |

The `/api/v1/capabilities` endpoint is the machine-readable version of that table. It
reports `scanner.state = unavailable` whenever `ESA_ZAP_API_URL` is empty; no code path
fabricates a scan.

## Data at rest

- Passwords: PBKDF2-HMAC-SHA256, 260k iterations, per-user salt.
- Authorization evidence files: stored under `ESA_DATA_DIR/evidence`, named by SHA-256.
  On Render's ephemeral disk this must move to object storage before production use.
- Evidence and scan artefacts are redacted before they reach a report.
