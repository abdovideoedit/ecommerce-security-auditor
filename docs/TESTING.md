# Testing

## What runs

```bash
cd backend && pytest -q            # 96 tests
cd backend && python3 scripts/smoke_test.py   # 7 live checks over a socket
```

The pytest suite runs against an in-memory SQLite database and a fake DNS resolver, so
no test touches the network.

## Coverage by file

| File | What it proves |
| --- | --- |
| `test_auth.py` | register, login, duplicate email, weak password, rate limit, tampered token |
| `test_projects.py` | create/list, tenant isolation, duplicate name, validation, role enforcement |
| `test_authorizations.py` (in `test_scope_api.py`) | expiry in the past, wildcard rejection, duplicate hostname |
| `test_scope_guard.py` | scheme, userinfo, allowlist, subdomain opt-in, lookalike suffix, private/loopback/link-local/metadata addresses, decimal-IP SSRF, DNS failure, port pinning, redirect out of scope, hop limit |
| `test_scope_api.py` | refused without authorization, allowed with one, unlisted host, expired, revoked, private address, evidence upload |
| `test_audit.py` | actions recorded, refusals recorded, audit is tenant scoped |
| `test_errors.py` | database failure envelope, 404, capabilities honesty, security headers |
| `test_scanner_normalize.py` | severity and confidence mapping, OWASP mapping, fingerprint stability, redaction of cookies, tokens, passwords, card numbers, emails and JWTs |
| `test_scans_api.py` | scan refused without authorization, refused for an unlisted host, active profile refused, queued scan carries its scope proof, worker fails a job honestly when no scanner exists |
| `test_ai_guard.py` | instruction-like evidence neutralised, evidence truncated, system prompt states evidence is data, invented finding id rejected, non-JSON rejected, priority and likelihood clamped |
| `test_http_probe.py` | each passive check against a synthetic response: clean response silent, plain HTTP, missing headers, short HSTS, cookie attributes, wildcard CORS with and without credentials, technology disclosure, stack trace |
| `test_scans_api.py` (probe cases) | the built-in module completes a job and writes findings, and a failed fetch is recorded as a failure |
| `test_analysis_api.py` | no findings is refused, template fallback when no model is configured, model path recorded, invented id falls back instead of being stored, capabilities report the AI state |

## Error cases from the spec, mapped

| Spec case | Test |
| --- | --- |
| Unauthorized Target | `test_scope_check_without_authorization_is_refused` |
| Expired Authorization | `test_expired_authorization_blocks_scope` |
| Invalid Scope | `test_unlisted_hostname_is_invalid_scope` |
| Redirect Outside Scope | `test_redirect_outside_scope_is_refused` |
| Duplicate Findings | not applicable in 0.1 (no findings yet); duplicate hostname and duplicate project are covered |
| Invalid API Input | `test_invalid_project_payload`, `test_wildcard_domain_rejected` |
| Database Failure | `test_database_failure_returns_structured_error` |
| Scanner Failure | not applicable in 0.1; `/capabilities` honesty is covered |
| Report Generation Failure | not applicable in 0.1 |

## Not tested yet

- Postgres-specific behaviour (JSON columns, `FOR UPDATE SKIP LOCKED`): the suite runs on
  SQLite. The migration and the models are dialect-neutral but that is not the same as
  tested on Postgres.
- Browser-level frontend tests. The Next.js production build is the first gate and it is
  not verified yet (see the release notes).
- Load and concurrency.
