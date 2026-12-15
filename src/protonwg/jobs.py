"""
In-memory async job registry for the control API.

The control API's side-effecting actions (rotate, speedtest) are slow (seconds)
and must not overlap — two rotations at once, or a rotation during a speedtest,
would fight over ``wg0``. So:

* **One job at a time, globally.** A single non-blocking run-lock gates
  execution; a second submission while one is running is refused (the caller
  returns 409), rather than queued — the UI should reflect "busy", not silently
  stack work.
* **Fire-and-poll.** ``submit`` returns immediately with a job; the body runs on
  a daemon thread. Clients poll :meth:`JobManager.get` (``GET /jobs/{id}``) for
  ``state`` / ``progress`` / ``result`` until it's terminal.
* **Thread-safe snapshots.** Each job guards its own mutable fields; ``snapshot``
  returns a plain dict safe to serialise while the worker is still writing.

Pure threading — no FastAPI import — so it unit-tests on any machine.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Callable


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Job:
    """One unit of background work and its live progress."""

    def __init__(self, kind: str, created_by: str) -> None:
        self.id = uuid.uuid4().hex[:16]
        self.kind = kind
        self.created_by = created_by
        self.state = "queued"  # queued | running | done | error
        self.progress = 0  # 0..100
        self.message = ""
        self.result: dict[str, Any] | None = None
        self.error: str | None = None
        self.created_at = _now_iso()
        self.started_at: str | None = None
        self.finished_at: str | None = None
        self.log: list[dict[str, str]] = []
        self._lock = threading.Lock()

    # ---- worker-side mutation (call from the job body) --------------------

    def update(self, progress: int | None = None, message: str | None = None) -> None:
        with self._lock:
            if progress is not None:
                self.progress = max(0, min(100, progress))
            if message is not None:
                self.message = message
                self.log.append({"ts": _now_iso(), "message": message})

    # ---- reader-side ------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "kind": self.kind,
                "created_by": self.created_by,
                "state": self.state,
                "progress": self.progress,
                "message": self.message,
                "result": self.result,
                "error": self.error,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "log": list(self.log),
            }


class JobManager:
    """Registry + the single global run-lock."""

    def __init__(self, keep: int = 50) -> None:
        self._jobs: dict[str, Job] = {}
        self._order: list[str] = []
        self._keep = keep
        self._registry_lock = threading.Lock()
        self._run_lock = threading.Lock()

    def running_job_id(self) -> str | None:
        with self._registry_lock:
            for jid in reversed(self._order):
                j = self._jobs.get(jid)
                if j and j.state in ("queued", "running"):
                    return jid
        return None

    def get(self, job_id: str) -> Job | None:
        with self._registry_lock:
            return self._jobs.get(job_id)

    def submit(
        self, kind: str, created_by: str, body: Callable[[Job], dict[str, Any]]
    ) -> Job | None:
        """
        Start ``body(job)`` on a daemon thread if no job is running. Returns the
        new Job, or ``None`` if another job holds the run-lock (caller → 409).
        """
        if not self._run_lock.acquire(blocking=False):
            return None
        job = Job(kind=kind, created_by=created_by)
        with self._registry_lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            self._evict_locked()

        def _runner() -> None:
            try:
                job.state = "running"
                job.started_at = _now_iso()
                result = body(job)
                job.result = result
                job.state = "done"
                if job.progress < 100:
                    job.update(progress=100)
            except Exception as exc:  # noqa: BLE001 — surface any failure to the client
                job.error = f"{type(exc).__name__}: {exc}"
                job.state = "error"
            finally:
                job.finished_at = _now_iso()
                self._run_lock.release()

        threading.Thread(target=_runner, name=f"job-{job.kind}-{job.id}", daemon=True).start()
        return job

    def _evict_locked(self) -> None:
        # Drop oldest *terminal* jobs beyond the keep limit; never evict a job
        # that's still queued/running.
        while len(self._order) > self._keep:
            for i, jid in enumerate(self._order):
                j = self._jobs.get(jid)
                if j is None or j.state in ("done", "error"):
                    self._order.pop(i)
                    self._jobs.pop(jid, None)
                    break
            else:
                break
