# Security policy

## Rules the code enforces

1. **No scan without an authorization.** `require_scope()` raises `unauthorized_target`
   when a project has no active authorization.
2. **No hostname outside the allowlist.** Matching is exact; `include_subdomains` is a
   per-entry opt-in. Wildcards are rejected at the API boundary.
3. **Private address space is refused.** Every resolved address is classified before a
   connection is attempted, including decimal, octal and IPv4-mapped forms, because the
   check runs on the resolved address rather than on the string.
4. **Redirects are re-validated** hop by hop, with a hop limit.
5. **Authorization expiry is evaluated per request**, not stored as a stale boolean.
6. **Revocation is immediate**: the next scope decision sees `revoked`.
7. **Every decision is audited**, including refusals.
8. **No destructive testing, no password guessing, no customer-data extraction, no real
   payment.** These are product rules, not configuration.

## Deliberately out of scope

Coupon discovery, coupon enumeration and code guessing against any store are not built
and will not be. A discount code that is not published is a system the operator did not
open to you; testing it is exploitation, not assessment. The cart and discount modules
test only the owner's own authorised target with synthetic accounts and data.

## Evidence and authorization documents

The API stores the evidence reference, a free-text description and, optionally, the
signed document with its SHA-256 bound to the authorization row. **This is a record, not
a verification.** A ticked box is not consent. Before any engagement against a real
third-party store, a human must read the document, confirm it names the hostnames and
the window, and confirm the signer is entitled to grant it. The platform cannot do that
judgement for you and does not pretend to.

## Known limitations in 0.1

- The login rate limiter is in-process. On more than one instance it is per-instance;
  move it to Redis before scaling out.
- Tokens are bearer JWTs valid for 12 hours. No refresh, no revocation list yet.
- No MFA yet (Release 1.0).
- `ESA_ALLOW_PRIVATE_TARGETS=true` disables the private-address check. It exists only
  for the local Juice Shop lab and must never be set on a deployed instance.
- Audit rows are append-only by convention: the API has no update or delete route, but
  a database operator can still alter them. Ship them to external storage for real
  tamper evidence.

## Reporting a problem

Open an issue in the repository with the smallest reproduction you can, and do not
include real customer data.
