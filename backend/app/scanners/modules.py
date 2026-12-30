"""What the assessment engine actually tests, and what it does not.

The platform reports this list through /api/v1/capabilities so nobody has to guess what a
"scan" covered. A module is marked implemented only when a check exists in this repository
and runs against the authorised target.
"""
from __future__ import annotations

IMPLEMENTED = [
    {
        "code": "A",
        "name": "HTTP security",
        "status": "implemented",
        "engine": "http-probe",
        "checks": [
            "HTTPS only, and HSTS presence and max-age",
            "Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy",
            "cookie attributes: Secure, HttpOnly, SameSite",
            "CORS origin and credential combination",
            "technology disclosure in Server, X-Powered-By and friends",
            "stack traces and SQL errors in the response body",
        ],
        "limits": "One GET to the authorised URL. Redirects are re-validated against the same allowlist.",
    },
    {
        "code": "G",
        "name": "API surface, passive part",
        "status": "partial",
        "engine": "http-probe",
        "checks": [
            "error disclosure through the response body and headers",
            "CORS policy of the endpoint under test",
        ],
        "limits": "Authentication, authorisation, rate limiting and schema review need requests the platform does not make without an interactive harness.",
    },
]

NOT_IMPLEMENTED = [
    {
        "code": "B",
        "name": "Authentication",
        "status": "not_implemented",
        "needs": "A harness that registers synthetic accounts on the target and drives login, session, recovery and MFA flows. Not built: it writes to the target's user table.",
    },
    {
        "code": "C",
        "name": "Authorisation",
        "status": "not_implemented",
        "needs": "Two synthetic accounts and an object-ownership matrix (order and cart ids) driven against the target. Not built.",
    },
    {
        "code": "D",
        "name": "Shopping cart",
        "status": "not_implemented",
        "needs": "Synthetic carts and price recalculation against the target's own cart endpoints. Not built, and coupon guessing is out of scope by policy.",
    },
    {
        "code": "E",
        "name": "Order management",
        "status": "not_implemented",
        "needs": "Synthetic orders and state-transition checks. Not built: it creates real records in the target.",
    },
    {
        "code": "F",
        "name": "Payment security",
        "status": "not_implemented",
        "needs": "A sandbox merchant account and webhook capture. Not built. The platform never sends a real payment.",
    },
]


def module_capability() -> dict:
    return {
        "implemented": IMPLEMENTED,
        "not_implemented": NOT_IMPLEMENTED,
        "note": "A module appears under implemented only when its checks exist and run against the authorised target.",
    }
