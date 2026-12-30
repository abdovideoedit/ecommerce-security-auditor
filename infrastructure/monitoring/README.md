# Monitoring

`GET /api/v1/health` returns `{"status": "ok"|"degraded", "database": "up"|"down"}` and is
the Render health check. Every response carries `x-request-id`, and every log line is a
JSON object with the same id, so a failing request can be traced from the edge log to the
application log.

Not wired yet: metrics, tracing, error aggregation. Planned for Release 1.0.
