"""In-process job worker.

The deployed free tier has no Redis and no Celery. This thread polls the scan_jobs table
for queued work, so the API and the worker share one source of truth. With Redis
available the same claim_next()/run_job() pair runs under a Celery task instead.
"""
from __future__ import annotations

import logging
import threading
import time

from app.core.db import SessionLocal
from app.scanners.registry import get_adapter
from app.services.scanning import claim_next, run_job

logger = logging.getLogger("esa.worker")


class InProcessWorker:
    def __init__(self, poll_seconds: float = 5.0) -> None:
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="esa-worker", daemon=True)
        self._thread.start()
        logger.info("in-process worker started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception:  # noqa: BLE001 - the loop must survive a bad job
                logger.exception("worker tick failed")
            self._stop.wait(self.poll_seconds)

    def _tick(self) -> None:
        with SessionLocal() as db:
            job = claim_next(db)
            if job is None:
                return
            logger.info("claimed scan job %s", job.id)
            if job.scanner == "http-probe":
                run_job(db, job, None)
                return
            try:
                adapter = get_adapter()
            except Exception as exc:  # noqa: BLE001 - record unavailability, do not crash
                from datetime import datetime, timezone

                from app.models.enums import ScanStatus

                job.status = ScanStatus.failed
                job.error_code = "scanner_unavailable"
                job.error_message = str(exc)
                job.finished_at = datetime.now(timezone.utc)
                db.commit()
                return
            run_job(db, job, adapter)
