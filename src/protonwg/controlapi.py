"""
FastAPI control API for the rotator — read state, trigger rotations/speedtests as
async jobs, and serve the Home-Screen web app.

Security model (critical): this binds **127.0.0.1 only** and is published solely
via ``tailscale serve`` over HTTPS. Tailscale serve authenticates the caller and
injects a trustworthy ``Tailscale-User-Login`` header; because serve on loopback
is the *only* ingress, that header can't be forged by a remote client. Every
endpoint except ``/health`` requires it to equal the configured ``allowed_login``.
Never bind this to a LAN/public address — that would make the header spoofable.

Heavy imports (``ProtonClient`` and friends) are done lazily inside handlers so
this module imports on any machine for unit testing.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .events import append_event, read_tail
from .jobs import Job, JobManager
from .paths import ProjectPaths

WEB_DIR = Path(__file__).parent / "web"

# Fire-and-forget maintenance actions (validated before the heavy apiserver import).
_MAINTENANCE_ACTIONS = ("health-check", "swap-check", "refresh", "rebuild-pool")


class RotateRequest(BaseModel):
    server: str | None = None  # optional logical_name, e.g. "UK#879"


def _client_is_loopback(request: Request) -> bool:
    host = request.client.host if request.client else ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_app(
    *,
    project_root: str | Path,
    iface: str = "wg0",
    allowed_login: str,
    dev_allow_local: bool = False,
    rotate_cooldown_s: int = 60,
) -> FastAPI:
    paths = ProjectPaths.from_root(project_root)
    jobs = JobManager()
    app = FastAPI(title="protonwg control API", version=__version__)

    cooldown_lock = threading.Lock()
    last_rotate = {"at": 0.0}  # time.monotonic() of the last rotate submission

    # ---- auth -------------------------------------------------------------

    def require_user(
        request: Request,
        tailscale_user_login: str | None = Header(default=None),
    ) -> str:
        if tailscale_user_login and tailscale_user_login == allowed_login:
            return tailscale_user_login
        # Local dev escape hatch: only for loopback callers, only when enabled.
        if dev_allow_local and _client_is_loopback(request) and not tailscale_user_login:
            return "local-dev"
        raise HTTPException(status_code=403, detail="forbidden: Tailscale identity required")

    # ---- audit helper -----------------------------------------------------

    def audit(login: str, action: str, params: dict, job_id: str | None, result: str) -> None:
        append_event(
            paths.audit_log,
            {"login": login, "action": action, "params": params, "job_id": job_id, "result": result},
        )

    # ---- read endpoints ---------------------------------------------------

    @app.get("/health")
    def health() -> dict:
        from datetime import datetime, timezone
        return {"ok": True, "version": __version__,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    @app.get("/status")
    def status(login: str = Depends(require_user)) -> Any:
        from .apiserver import build_state_snapshot
        return build_state_snapshot(paths, iface=iface)

    @app.get("/speedtests")
    def speedtests(limit: int = 50, login: str = Depends(require_user)) -> list[dict]:
        return read_tail(paths.speedtests_log, limit=limit)

    @app.get("/rotations")
    def rotations(limit: int = 50, login: str = Depends(require_user)) -> list[dict]:
        return read_tail(paths.rotations_log, limit=limit)

    @app.get("/jobs/{job_id}")
    def job_status(job_id: str, login: str = Depends(require_user)) -> dict:
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="no such job")
        return job.snapshot()

    # ---- action endpoints -------------------------------------------------

    @app.post("/rotate", status_code=202)
    def rotate(req: RotateRequest, login: str = Depends(require_user)) -> dict:
        # 60s forced-rotation cooldown (anti double-tap; separate from perf backoff).
        now = time.monotonic()
        with cooldown_lock:
            remaining = rotate_cooldown_s - (now - last_rotate["at"])
            if remaining > 0:
                audit(login, "rotate", req.model_dump(), None, f"cooldown {remaining:.0f}s")
                raise HTTPException(
                    status_code=429,
                    detail=f"rotate cooldown active, retry in {remaining:.0f}s",
                    headers={"Retry-After": str(int(remaining) + 1)},
                )
            last_rotate["at"] = now

        job = jobs.submit("rotate", login, lambda j: _do_rotate(j, paths, iface, req.server, login))
        if job is None:
            # Busy — roll back the cooldown stamp so a refused attempt doesn't
            # start the clock.
            with cooldown_lock:
                last_rotate["at"] = 0.0
            raise HTTPException(status_code=409, detail={"busy": True, "running_job_id": jobs.running_job_id()})
        audit(login, "rotate", req.model_dump(), job.id, "accepted")
        return {"job_id": job.id}

    @app.post("/speedtest", status_code=202)
    def speedtest(login: str = Depends(require_user)) -> dict:
        job = jobs.submit("speedtest", login, lambda j: _do_speedtest(j, paths, iface, login))
        if job is None:
            raise HTTPException(status_code=409, detail={"busy": True, "running_job_id": jobs.running_job_id()})
        audit(login, "speedtest", {}, job.id, "accepted")
        return {"job_id": job.id}

    @app.post("/actions/{name}", status_code=202)
    def action(name: str, login: str = Depends(require_user)) -> JSONResponse:
        # Maintenance triggers (health-check / swap-check / refresh / rebuild-pool).
        # Fire-and-forget, mirroring the legacy LAN API so the menu-bar app keeps
        # these; distinct from the job-tracked /rotate and /speedtest.
        # Validate the name BEFORE importing apiserver (which pulls proton/libcrypto)
        # so an unknown action 404s cleanly and the import stays off the hot path.
        if name not in _MAINTENANCE_ACTIONS:
            raise HTTPException(status_code=404, detail=f"unknown action {name!r}")
        import threading as _th

        from .apiserver import ACTION_UNITS, run_rebuild_pool, trigger_unit

        if name in ACTION_UNITS:
            result = trigger_unit(ACTION_UNITS[name])
            audit(login, f"action:{name}", {}, None, "triggered" if result["started"] else "failed")
            return JSONResponse(result, status_code=202 if result["started"] else 502)
        _th.Thread(target=lambda: run_rebuild_pool(paths.root), daemon=True).start()
        audit(login, "action:rebuild-pool", {}, None, "triggered")
        return JSONResponse({"started": True}, status_code=202)

    # ---- web app ----------------------------------------------------------

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

        @app.get("/manifest.webmanifest")
        def manifest() -> FileResponse:
            return FileResponse(str(WEB_DIR / "manifest.webmanifest"),
                                media_type="application/manifest+json")

    return app


# ---- job bodies (heavy imports lazily) ------------------------------------


def _do_rotate(job: Job, paths: ProjectPaths, iface: str, server: str | None, login: str) -> dict:
    from datetime import datetime, timezone

    from .api import ProtonClient
    from .hotloop import (
        HotLoopState, Policy, decide, execute_swap, fetch_loads,
        get_current_peer_pubkey, get_handshake_age_seconds,
    )
    from .library import Library

    job.update(10, "reading current tunnel")
    lib = Library.load(paths.library_file)
    current_pubkey = get_current_peer_pubkey(iface)
    handshake_age = get_handshake_age_seconds(iface)

    job.update(25, "fetching live server loads")
    client = ProtonClient(paths.session_file)
    loads = fetch_loads(client)

    # Explicit target → exclude everything else so decide() must pick it.
    exclude: set[str] | None = None
    if server:
        target = next((e for e in lib.pool if e.logical_name == server), None)
        if target is None:
            raise ValueError(f"server {server!r} not in pool")
        exclude = {e.logical_id for e in lib.pool if e.logical_id != target.logical_id}

    job.update(45, "choosing exit" if not server else f"targeting {server}")
    state = HotLoopState.load(paths.hotloop_state)
    policy = Policy(min_improvement=0.0, min_interval_minutes=0, interface=iface)
    decision = decide(
        lib.pool, loads, current_pubkey, handshake_age, state, policy,
        exclude_logical_ids=exclude or set(), force_swap=True,
        force_reason=f"manual rotate by {login}" + (f" to {server}" if server else ""),
    )
    if decision.action != "swap" or decision.target is None:
        job.update(100, "no change")
        rec = {"source": "manual", "by": login, "ok": False, "reason": decision.reason, "job_id": job.id}
        append_event(paths.rotations_log, rec)
        return {"swapped": False, "reason": decision.reason}

    from_name = decision.current_entry.logical_name if decision.current_entry else None
    job.update(65, f"swapping to {decision.target.logical_name}")
    result = execute_swap(decision.target, paths.root, policy)

    if result.ok:
        state.last_swap_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        state.last_swap_target_logical = decision.target.logical_name
        state.last_swap_result = "ok"
        state.swap_count_total += 1
        state.save(paths.hotloop_state)

    rec = {
        "source": "manual", "by": login, "ok": result.ok,
        "from_logical": from_name,
        "to_logical": decision.target.logical_name, "to_ip": decision.target.endpoint_ip,
        "result": "ok" if result.ok else ("rolled_back" if result.rolled_back else "failed"),
        "error": result.error, "job_id": job.id,
    }
    append_event(paths.rotations_log, rec)
    job.update(100, "done" if result.ok else f"failed: {result.error}")
    return {"swapped": result.ok, "to": decision.target.logical_name,
            "to_ip": decision.target.endpoint_ip, "result": rec["result"]}


def _do_speedtest(job: Job, paths: ProjectPaths, iface: str, login: str) -> dict:
    from .hotloop import get_tunnel_snapshot
    from .library import Library
    from .speedtest import run_speedtest

    job.update(5, "reading current exit")
    snap = get_tunnel_snapshot(iface)
    lib = Library.load(paths.library_file)
    current = next((e for e in lib.pool if e.peer_public_key == snap.peer_pubkey), None)

    rec = run_speedtest(
        exit_logical=current.logical_name if current else None,
        exit_ip=snap.endpoint_ip,
        progress=lambda pct, msg: job.update(pct, msg),
    )
    append_event(paths.speedtests_log, rec)
    job.update(100, "done")
    return rec
