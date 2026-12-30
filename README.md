# E-Commerce Security Auditor Pro Max

An authorised-assessment platform for e-commerce sites and order systems. Register a
target, record the authorization that covers it, and every check the platform will ever
make is gated on that record.

**Release 0.3.** Foundation (projects, authorization, scope control, audit), the ZAP
scanner adapter with normalisation and dedupe, and an AI analysis layer that degrades to a
deterministic template rather than inventing anything. E-commerce test modules and the
report engine are later releases and are not present yet.

## What is real in this release

- FastAPI backend with JWT auth, four roles, organization-scoped queries.
- Authorization records with evidence reference, optional signed document (SHA-256 bound),
  expiry and revocation.
- Exact hostname allowlist with opt-in subdomains, port pinning, wildcard rejection.
- SSRF guard: private, loopback, link-local, reserved and metadata addresses refused after
  DNS resolution; decimal-IP notation caught; DNS failure fails closed; redirects
  re-validated hop by hop.
- Scope preflight endpoint that answers without contacting the target.
- Append-only audit trail including refusals.
- 15 tables, Alembic migration (verified upgrade, downgrade and re-upgrade).
- Next.js dashboard in Arabic and English with real RTL/LTR switching and server-side
  token handling.
- Analysis layer: evidence-bound, injection-resistant, JSON-validated, with a template
  fallback when no model is configured.
- 83 pytest tests and a 7-check live smoke test, both passing.

## What is not built

- Scanner execution (ZAP adapter lands in 0.2). On a deployed instance without a ZAP URL,
  `/api/v1/capabilities` reports `scanner: unavailable` and no scan can be started.
- AI analysis, e-commerce test modules, reports, MFA, Redis/Celery.
- Coupon discovery. Not built, not planned. See `docs/SECURITY_POLICY.md`.

## Quick start

```bash
cp .env.example .env    # set ESA_SECRET_KEY
docker compose up --build
```

or see `docs/INSTALLATION.md` for the no-Docker path and Render.

## Layout

```
backend/    FastAPI app, models, services, security, alembic, tests, scripts
frontend/   Next.js app router, bilingual messages, components
infrastructure/  deployment and monitoring notes
docs/       ARCHITECTURE, SECURITY_POLICY, API, INSTALLATION, TESTING, THIRD_PARTY
```

## Documentation

- `docs/ARCHITECTURE.md` - components, scope decision flow, what runs on Render's free tier
- `docs/SECURITY_POLICY.md` - enforced rules, out-of-scope work, known limitations
- `docs/API.md` - endpoints and error codes
- `docs/TESTING.md` - what is tested and what is not
- `docs/THIRD_PARTY.md` - every external component with its licence
