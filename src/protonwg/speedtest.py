"""
On-demand speedtest through the Proton tunnel for the control API.

Deliberately self-contained (curl + Cloudflare's speed endpoints) rather than a
heavy Ookla client: a manual "Test Speed" that occasionally pulls/pushes a
bounded few MB won't trigger the per-IP throttling that sustained speedtests do.
Latency/loss reuse :func:`protonwg.perf.probe_latency`; throughput reuses
:func:`protonwg.perf.mbit_per_s`.

``run_speedtest`` is impure (shells out to curl); the parsing is split out as a
pure helper so it unit-tests without the network.
"""

from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from typing import Callable

from .perf import mbit_per_s, probe_latency

DEFAULT_DOWN_URL = "https://speed.cloudflare.com/__down?bytes="
DEFAULT_UP_URL = "https://speed.cloudflare.com/__up"


def parse_curl_metric(stdout: str) -> tuple[int, float] | None:
    """Parse ``"<bytes> <seconds>"`` from curl's ``-w`` output → (bytes, secs)."""
    try:
        size_s, time_s = stdout.strip().split()
        size = int(float(size_s))
        secs = float(time_s)
    except (ValueError, IndexError):
        return None
    if size <= 0 or secs <= 0:
        return None
    return size, secs


def _download_mbit(url: str, max_seconds: int) -> float | None:
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "--max-time", str(max_seconds),
             "-w", "%{size_download} %{time_total}", url],
            capture_output=True, text=True, timeout=max_seconds + 5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    parsed = parse_curl_metric(r.stdout)
    return mbit_per_s(parsed[0], parsed[1]) if parsed else None


def _upload_mbit(url: str, nbytes: int, max_seconds: int) -> float | None:
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "--max-time", str(max_seconds),
             "-X", "POST", "--data-binary", "@-",
             "-w", "%{size_upload} %{time_total}", url],
            input=b"\0" * nbytes,
            capture_output=True, timeout=max_seconds + 5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    parsed = parse_curl_metric(r.stdout.decode("utf-8", "replace"))
    return mbit_per_s(parsed[0], parsed[1]) if parsed else None


def run_speedtest(
    *,
    exit_logical: str | None = None,
    exit_ip: str | None = None,
    anchor: str = "1.1.1.1",
    down_url: str = DEFAULT_DOWN_URL,
    down_bytes: int = 25_000_000,
    up_url: str = DEFAULT_UP_URL,
    up_bytes: int = 8_000_000,
    max_seconds: int = 15,
    progress: Callable[[int, str], None] | None = None,
) -> dict:
    """
    Measure latency/loss, download and upload through the current tunnel and
    return a record (the caller appends it to ``speedtests.jsonl``). ``progress``
    is an optional ``(pct, message)`` sink wired to the job's live progress.
    """
    def _p(pct: int, msg: str) -> None:
        if progress:
            progress(pct, msg)

    _p(10, "pinging")
    rtt_ms, loss_pct = probe_latency(anchor, count=10, interval=0.3, timeout=2)

    _p(35, "measuring download")
    down_mbit = _download_mbit(f"{down_url}{down_bytes}", max_seconds)

    _p(70, "measuring upload")
    up_mbit = _upload_mbit(up_url, up_bytes, max_seconds)

    _p(95, "recording")
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "exit_logical": exit_logical,
        "exit_ip": exit_ip,
        "rtt_ms": round(rtt_ms, 1) if rtt_ms is not None else None,
        "loss_pct": loss_pct,
        "down_mbit": round(down_mbit, 1) if down_mbit is not None else None,
        "up_mbit": round(up_mbit, 1) if up_mbit is not None else None,
    }
