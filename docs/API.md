# API

Base path: `/api/v1`. Interactive docs: `/api/docs`.

All endpoints except `health`, `capabilities`, `auth/register` and `auth/login` need
`Authorization: Bearer <token>`.

## Errors

Every failure returns the same envelope:

```json
{"error": {"code": "invalid_scope", "message": "...", "detail": {"reason": "hostname_not_allowlisted"}}}
```

| code | HTTP | meaning |
| --- | --- | --- |
| `unauthenticated` | 401 | missing or invalid token |
| `forbidden` | 403 | role not permitted |
| `unauthorized_target` | 403 | no active authorization for the project |
| `expired_authorization` | 403 | every authorization has expired |
| `invalid_scope` | 403 | hostname, scheme or port outside the allowlist |
| `forbidden_network` | 403 | target resolves to a private/reserved address, or DNS failed |
| `not_found` | 404 | unknown or other-tenant resource |
| `conflict` | 409 | duplicate email, project name or hostname |
| `invalid_api_input` | 422 | payload validation |
| `too_many_requests` | 429 | login limiter |
| `database_failure` | 500 | database error |

## Endpoints

| Method | Path | Roles | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | any | liveness, database state |
| GET | `/capabilities` | any | what this instance can actually do |
| POST | `/auth/register` | public | create organization + owner |
| POST | `/auth/login` | public | access token |
| GET | `/auth/me` | any | current user |
| GET | `/projects` | any | list, paginated |
| POST | `/projects` | owner, admin, analyst | create |
| GET | `/projects/{id}` | any | detail with authorizations and hostnames |
| PATCH | `/projects/{id}` | owner, admin | rename, archive |
| GET | `/projects/{id}/authorizations` | any | list with effective status |
| POST | `/projects/{id}/authorizations` | owner, admin, analyst | register evidence + allowlist |
| POST | `/projects/{id}/authorizations/{aid}/evidence` | owner, admin, analyst | upload signed document (<=5 MB) |
| POST | `/projects/{id}/authorizations/{aid}/domains` | owner, admin | add hostname |
| DELETE | `/projects/{id}/authorizations/{aid}/domains/{did}` | owner, admin | remove hostname |
| POST | `/projects/{id}/authorizations/{aid}/revoke` | owner, admin | revoke |
| POST | `/projects/{id}/scope/check` | any | preflight a URL without contacting it |
| POST | `/projects/{id}/analysis` | owner, admin, analyst | analyse stored findings (model or template) |
| GET | `/projects/{id}/analysis` | any | latest analysis run with per-finding items |
| GET | `/projects/{id}/analysis/{run_id}` | any | one analysis run |
| POST | `/projects/{id}/reports` | owner, admin, analyst | build a report (`format`: `pdf`, `html`, `json`; `language`: `ar`, `en`) |
| GET | `/projects/{id}/reports` | any | the last 50 reports for the project |
| GET | `/projects/{id}/reports/{report_id}/download` | any | the stored report file |

Reports are rendered from stored rows only, never re-scanned. Each report row keeps the
file path and the SHA-256 of the bytes served, so a downloaded file can be checked against
the record. Generation and download both write audit entries. A render failure returns
`report_generation_failure` and stores nothing.
| GET | `/projects/{id}/findings` | any | findings, filter by severity and confidence |
| POST | `/projects/{id}/scans` | owner, admin, analyst | queue an assessment: `scanner` is `http-probe` (built in, default) or `owasp-zap` |
| GET | `/projects/{id}/scans` | any | scan history |
| POST | `/projects/{id}/scans/{sid}/cancel` | owner, admin, analyst | cancel a queued or running scan |
| GET | `/audit` | any | audit trail, filterable by action |

## Example

```bash
TOKEN=$(curl -s -X POST localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"..."}' | jq -r .access_token)

curl -s -X POST localhost:8000/api/v1/projects/$PROJECT/scope/check \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"url":"https://shop.example.com/cart"}'
```
