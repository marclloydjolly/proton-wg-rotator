"""Tests for the FastAPI control API: job registry, event logs, speedtest
parsing, and the HTTP surface (auth, cooldown, single-job concurrency)."""

from __future__ import annotations

import threading
import time

import pytest

from protonwg import events, jobs, speedtest

LOGIN = "tester@example.com"


# ---- events.jsonl ---------------------------------------------------------


def test_event_append_and_tail(tmp_path):
    p = tmp_path / "rot.jsonl"
    events.append_event(p, {"to_logical": "UK#1"})
    events.append_event(p, {"to_logical": "UK#2"})
    events.append_event(p, {"to_logical": "UK#3"})
    tail = events.read_tail(p, limit=2)
    assert [r["to_logical"] for r in tail] == ["UK#3", "UK#2"]  # newest-first
    assert all("ts" in r for r in tail)  # ts auto-stamped


def test_read_tail_missing_file_is_empty(tmp_path):
    assert events.read_tail(tmp_path / "nope.jsonl", limit=5) == []


def test_read_tail_skips_malformed_trailing_line(tmp_path):
    p = tmp_path / "a.jsonl"
    events.append_event(p, {"x": 1})
    with p.open("a") as fh:
        fh.write('{"x": 2, bro')  # interrupted write
    tail = events.read_tail(p, limit=10)
    assert [r["x"] for r in tail] == [1]


# ---- jobs -----------------------------------------------------------------


def test_job_runs_and_reports_result():
    mgr = jobs.JobManager()
    job = mgr.submit("t", "me", lambda j: {"answer": 42})
    assert job is not None
    _wait(mgr, job.id)
    snap = mgr.get(job.id).snapshot()
    assert snap["state"] == "done" and snap["result"]["answer"] == 42 and snap["progress"] == 100


def test_job_error_is_captured():
    mgr = jobs.JobManager()
    def boom(j):
        raise RuntimeError("nope")
    job = mgr.submit("t", "me", boom)
    _wait(mgr, job.id)
    snap = mgr.get(job.id).snapshot()
    assert snap["state"] == "error" and "nope" in snap["error"]


def test_only_one_job_at_a_time():
    mgr = jobs.JobManager()
    gate = threading.Event()
    first = mgr.submit("t", "me", lambda j: gate.wait(2) or {"ok": True})
    assert first is not None
    second = mgr.submit("t", "me", lambda j: {"ok": True})
    assert second is None  # busy
    assert mgr.running_job_id() == first.id
    gate.set()
    _wait(mgr, first.id)
    # Lock freed → a new job can start.
    third = mgr.submit("t", "me", lambda j: {"ok": True})
    assert third is not None


def _wait(mgr, job_id, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if mgr.get(job_id).snapshot()["state"] in ("done", "error"):
            return
        time.sleep(0.02)
    raise AssertionError("job did not finish")


# ---- speedtest parsing ----------------------------------------------------


def test_parse_curl_metric_ok():
    assert speedtest.parse_curl_metric("8000000 0.5") == (8000000, 0.5)


def test_parse_curl_metric_rejects_zero_and_junk():
    assert speedtest.parse_curl_metric("0 0.5") is None
    assert speedtest.parse_curl_metric("8000000 0") is None
    assert speedtest.parse_curl_metric("garbage") is None


# ---- HTTP surface ---------------------------------------------------------

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from protonwg import controlapi  # noqa: E402


def _app(tmp_path, **kw):
    return controlapi.create_app(project_root=tmp_path, allowed_login=LOGIN, **kw)


def test_health_is_public(tmp_path):
    c = TestClient(_app(tmp_path))
    r = c.get("/health")
    assert r.status_code == 200 and r.json()["ok"] is True


def test_reads_require_matching_login(tmp_path):
    c = TestClient(_app(tmp_path))
    assert c.get("/rotations").status_code == 403                                  # no header
    assert c.get("/rotations", headers={"Tailscale-User-Login": "evil@x"}).status_code == 403
    r = c.get("/rotations", headers={"Tailscale-User-Login": LOGIN})
    assert r.status_code == 200 and r.json() == []


def test_dev_allow_local_bypasses_on_loopback(tmp_path, monkeypatch):
    # TestClient's synthetic client host isn't a real loopback IP, so simulate a
    # loopback caller; under real uvicorn on 127.0.0.1 this guard passes.
    monkeypatch.setattr(controlapi, "_client_is_loopback", lambda request: True)
    c = TestClient(_app(tmp_path, dev_allow_local=True))
    assert c.get("/rotations").status_code == 200


def test_rotate_cooldown(tmp_path, monkeypatch):
    monkeypatch.setattr(controlapi, "_do_rotate", lambda *a, **k: {"swapped": False})
    c = TestClient(_app(tmp_path, rotate_cooldown_s=60))
    h = {"Tailscale-User-Login": LOGIN}
    r1 = c.post("/rotate", json={}, headers=h)
    assert r1.status_code == 202 and "job_id" in r1.json()
    r2 = c.post("/rotate", json={}, headers=h)
    assert r2.status_code == 429 and "Retry-After" in r2.headers


def test_actions_require_auth_and_reject_unknown(tmp_path):
    c = TestClient(_app(tmp_path))
    assert c.post("/actions/refresh").status_code == 403  # no header
    r = c.post("/actions/not-a-thing", headers={"Tailscale-User-Login": LOGIN})
    assert r.status_code == 404


def test_second_job_is_rejected_409(tmp_path, monkeypatch):
    gate = threading.Event()
    monkeypatch.setattr(controlapi, "_do_speedtest", lambda *a, **k: gate.wait(2) or {"ok": True})
    monkeypatch.setattr(controlapi, "_do_rotate", lambda *a, **k: {"ok": True})
    c = TestClient(_app(tmp_path))
    h = {"Tailscale-User-Login": LOGIN}
    r1 = c.post("/speedtest", headers=h)
    assert r1.status_code == 202
    r2 = c.post("/rotate", json={}, headers=h)   # different action, same global lock
    assert r2.status_code == 409
    gate.set()
