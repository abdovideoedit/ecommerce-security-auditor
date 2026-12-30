# Deployment

The Render blueprint lives at the repository root as `render.yaml`, which is where
Render looks for it. This folder keeps the notes that do not fit in the blueprint.

Free tier: backend web service, frontend web service, one Postgres instance. No Redis, no
Celery, no OWASP ZAP. `/api/v1/capabilities` reports the scanner as unavailable, and no
scan can be started there.
