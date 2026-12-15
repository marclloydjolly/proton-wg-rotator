"""
Measured-performance signal for swap-check.

Proton's ``/vpn/v1/logicals`` Score/Load tells us what Proton *advertises*, not
what the exit actually delivers. A congested exit can keep a healthy-looking
Load while real throughput collapses and latency-under-load blows out to
multiple seconds — the exact failure the rotator used to sail straight past,
because score-based swapping saw nothing wrong.

This module adds a *cheap* real-world probe and the pure logic that turns a
rolling history of probes into a "this exit is genuinely bad, move" verdict —
with hysteresis and exponential backoff so a single trough never causes a
tunnel flip-flop.

Design constraints learned the hard way:

* **Never saturate to measure.** Hammering a big download is what makes Proton
  throttle the exit IP in the first place, which would make the probe *cause*
  the badness it's trying to detect. So the probe is a small ICMP burst; load
  is read *passively* from the wg interface's byte counters.
* **Idle latency lies, but idle loss doesn't.** A congested exit still pings
  ~50 ms when idle, so a *latency* sample only counts as evidence when the probe
  window actually carried organic traffic (``loaded``). *Packet loss*, however,
  is real whether or not the tunnel is loaded — a healthy exit doesn't drop
  pings even when idle. So the hysteresis window keeps every ``loaded`` sample
  (latency is meaningful) **and** every ``bad`` sample (loss fired, load or not),
  and ignores only idle-*clean* samples — if nobody's using the tunnel and
  nothing's dropping, there's no problem to fix. (Earlier this module discarded
  all idle samples, which silently threw away the loss signal and let congested,
  packet-dropping exits sail straight past the swap logic.)

Everything here except :func:`probe_latency` / :func:`read_iface_bytes` is pure
and unit-tested.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable


# ---- tunables (balanced profile; CLI overrides these) ---------------------


@dataclass(frozen=True)
class PerfThresholds:
    # A tick is "bad" if loss exceeds this...
    loss_pct: float = 3.0
    # ...or median RTT exceeds max(rtt_floor_ms, baseline * rtt_mult).
    rtt_floor_ms: float = 250.0
    rtt_mult: float = 3.0
    # A probe window counts as "loaded" if organic throughput exceeded this.
    load_min_mbit: float = 2.0
    # Active-load probe: a small bounded pull through the tunnel so throughput and
    # latency-under-load are measured every tick instead of only when the user
    # happens to be downloading. Throughput below this (when we actually moved
    # bytes) is bad — this is what catches a congested exit that is simply *slow*
    # without dropping packets.
    active_min_mbit: float = 15.0
    # Load%-tier proactive swap: when Proton's advertised Load for the current
    # exit is at/above `load_tier_floor` AND a viable alternative is at least
    # `load_tier_gap` points lower, treat the exit as overloaded (early warning,
    # before throughput even collapses). Uses the same hysteresis window/need.
    load_tier_floor: int = 55
    load_tier_gap: int = 20
    # Hysteresis: bad in >= `need` of the last `window` *informative* samples.
    window: int = 4
    need: int = 3
    # Exponential backoff between performance swaps.
    backoff_base_min: int = 15
    backoff_cap_min: int = 120
    backoff_window_min: int = 180
    # Circuit breaker: halt perf-swapping past this many in the window.
    breaker_max: int = 4
    breaker_window_min: int = 60
    # How long a swapped-away-from exit stays excluded from re-selection.
    cooldown_min: int = 30


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(iso: str) -> datetime | None:
    try:
        return datetime.fromisoformat(iso)
    except (ValueError, TypeError):
        return None


# ---- ping / counter probes (impure) ---------------------------------------


_RTT_RE = re.compile(
    r"=\s*[\d.]+/([\d.]+)/[\d.]+/([\d.]+)\s*ms"
)  # min/AVG/max/MDEV
_LOSS_RE = re.compile(r"([\d.]+)%\s*packet loss")


def parse_ping(output: str) -> tuple[float | None, float]:
    """
    Parse Linux ``ping`` summary -> ``(rtt_avg_ms, loss_pct)``.

    ``rtt_avg_ms`` is None on total loss (no rtt line). ``loss_pct`` defaults to
    100.0 if the loss line is somehow missing (treat unparseable as fully bad).
    """
    loss_m = _LOSS_RE.search(output)
    loss = float(loss_m.group(1)) if loss_m else 100.0
    rtt_m = _RTT_RE.search(output)
    rtt = float(rtt_m.group(1)) if rtt_m else None
    return rtt, loss


def probe_latency(anchor: str, *, count: int, interval: float, timeout: int) -> tuple[float | None, float]:
    """Run one ICMP burst to `anchor` through the default route; parse it."""
    deadline = int(count * interval) + timeout + 5
    try:
        r = subprocess.run(
            ["ping", "-n", "-c", str(count), "-i", str(interval), "-W", str(timeout), anchor],
            capture_output=True,
            text=True,
            timeout=deadline,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, 100.0
    return parse_ping(r.stdout)


def download_probe(url: str, *, max_seconds: int) -> float | None:
    """
    Pull `url` through the default route (= the tunnel on this gateway), capped
    at `max_seconds`, and return measured throughput in Mbit/s. Returns ``None``
    if no bytes moved (endpoint unreachable / curl missing), so the caller treats
    throughput as "unknown" rather than "slow".

    Bounded two ways: the request asks for a small fixed byte count (the caller
    builds that into `url`), and `max_seconds` caps the time. On a healthy fast
    exit it finishes in a fraction of a second moving only those few MB (cheap);
    on a congested exit the time cap stops it early moving even less — never a
    saturating speedtest that would itself invite Proton's per-IP throttling.
    """
    try:
        r = subprocess.run(
            [
                "curl", "-s", "-o", "/dev/null",
                "--max-time", str(max_seconds),
                "-w", "%{size_download} %{time_total}",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=max_seconds + 5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    try:
        size_s, time_s = r.stdout.strip().split()
        size = int(float(size_s))
        secs = float(time_s)
    except (ValueError, IndexError):
        return None
    if size <= 0 or secs <= 0:
        return None
    return mbit_per_s(size, secs)


def active_probe(
    anchor: str,
    url: str,
    *,
    max_seconds: int,
    ping_count: int,
    ping_interval: float,
    ping_timeout: int,
) -> tuple[float | None, float, float | None]:
    """
    Generate a small bounded load and measure under it: pull `url` in a thread
    while pinging `anchor` concurrently. Returns ``(rtt_ms, loss_pct, mbit)``.

    The ping now overlaps real traffic, so RTT is genuine latency-under-load; the
    download yields throughput. ``mbit`` is None if nothing downloaded.
    """
    import threading

    box: dict[str, float | None] = {"mbit": None}

    def _dl() -> None:
        box["mbit"] = download_probe(url, max_seconds=max_seconds)

    t = threading.Thread(target=_dl, daemon=True)
    t.start()
    rtt, loss = probe_latency(
        anchor, count=ping_count, interval=ping_interval, timeout=ping_timeout
    )
    t.join(timeout=max_seconds + 5)
    return rtt, loss, box["mbit"]


def read_iface_bytes(rx_tx_reader) -> tuple[int | None, int | None]:
    """
    Return ``(rx_bytes, tx_bytes)`` for the tunnel.

    ``rx_tx_reader`` is injected so tests don't need a live interface; in
    production swap-check passes a thunk over ``get_tunnel_snapshot``.
    """
    try:
        return rx_tx_reader()
    except Exception:
        return None, None


def mbit_per_s(bytes_delta: int, seconds: float) -> float:
    if seconds <= 0 or bytes_delta < 0:
        return 0.0
    return (bytes_delta * 8.0) / 1_000_000.0 / seconds


# ---- one sample -----------------------------------------------------------


@dataclass
class PerfSample:
    ts: str
    logical_id: str
    rtt_ms: float | None
    loss_pct: float
    load_mbit: float
    loaded: bool
    bad: bool

    def to_dict(self) -> dict:
        return {
            "ts": self.ts,
            "logical_id": self.logical_id,
            "rtt_ms": self.rtt_ms,
            "loss_pct": self.loss_pct,
            "load_mbit": round(self.load_mbit, 2),
            "loaded": self.loaded,
            "bad": self.bad,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "PerfSample":
        return cls(
            ts=d.get("ts", ""),
            logical_id=d.get("logical_id", ""),
            rtt_ms=d.get("rtt_ms"),
            loss_pct=float(d.get("loss_pct", 0.0)),
            load_mbit=float(d.get("load_mbit", 0.0)),
            loaded=bool(d.get("loaded", False)),
            bad=bool(d.get("bad", False)),
        )


def classify_bad(
    rtt_ms: float | None,
    loss_pct: float,
    loaded: bool,
    baseline_ms: float | None,
    th: PerfThresholds,
    throughput_mbit: float | None = None,
) -> bool:
    """
    Is this probe evidence of a genuinely bad exit?

    * Packet loss over threshold is bad whether or not the window was loaded —
      loss doesn't need traffic to be meaningful.
    * If we actively measured throughput (``throughput_mbit`` is not None) and it
      came in below ``active_min_mbit`` while loaded, the exit is slow — bad even
      with zero loss and fine latency. This is the "congested but not dropping"
      case a passive ping can't see. ``None`` means we didn't move bytes this
      tick (e.g. probe endpoint unreachable), so throughput says nothing.
    * High latency only counts when the window was *loaded* (idle latency on a
      congested exit looks fine, so we must not read it as either good or bad).
    * Total loss (rtt None) with a loaded window is bad.
    """
    if loss_pct > th.loss_pct:
        return True
    if not loaded:
        return False
    if throughput_mbit is not None and throughput_mbit < th.active_min_mbit:
        return True
    if rtt_ms is None:
        return True
    ceiling = th.rtt_floor_ms
    if baseline_ms:
        ceiling = max(ceiling, baseline_ms * th.rtt_mult)
    return rtt_ms > ceiling


def update_baseline(baseline_ms: float | None, sample: PerfSample, *, alpha: float = 0.3) -> float | None:
    """
    Slowly track an exit's healthy loaded RTT via EWMA over *good loaded*
    samples. Bad or idle samples don't move it, so a bad spell can't inflate the
    baseline into never-firing-again.
    """
    if not sample.loaded or sample.bad or sample.rtt_ms is None:
        return baseline_ms
    if baseline_ms is None:
        return sample.rtt_ms
    return (1 - alpha) * baseline_ms + alpha * sample.rtt_ms


# ---- rolling verdict (pure) -----------------------------------------------


def recent_for_logical(
    samples: Iterable[PerfSample], logical_id: str, limit: int
) -> list[PerfSample]:
    """
    Most-recent `limit` *informative* samples for `logical_id`, oldest-first.

    A sample is informative if it was ``loaded`` (latency is meaningful) **or**
    flagged ``bad`` (packet loss fired, which is real whether or not the tunnel
    was carrying traffic). Only idle-*clean* samples are skipped — they carry no
    signal. This is what lets a congested, packet-dropping exit accumulate toward
    a swap even when the probe never coincides with organic download traffic.
    """
    mine = [
        s
        for s in samples
        if s.logical_id == logical_id and (s.loaded or s.bad)
    ]
    return mine[-limit:]


def sustained_bad(samples: list[PerfSample], logical_id: str, th: PerfThresholds) -> tuple[bool, int, int]:
    """
    Hysteresis gate: bad in >= `need` of the last `window` *informative* samples
    (loaded, or bad-via-loss) for the current exit.
    Returns ``(is_sustained, bad_count, considered)``.
    """
    window = recent_for_logical(samples, logical_id, th.window)
    bad = sum(1 for s in window if s.bad)
    return (len(window) >= th.need and bad >= th.need, bad, len(window))


# ---- backoff + breaker (pure) ---------------------------------------------


def _events_in_window(events: Iterable[str], now: datetime, minutes: int) -> int:
    cutoff = now - timedelta(minutes=minutes)
    n = 0
    for iso in events:
        ts = _parse_iso(iso)
        if ts and ts >= cutoff:
            n += 1
    return n


def required_dwell_minutes(perf_swap_events: Iterable[str], now: datetime, th: PerfThresholds) -> int:
    """
    Exponential backoff: the more performance swaps we've already done recently,
    the longer we must wait before another. base * 2**(recent), capped.
    """
    recent = _events_in_window(perf_swap_events, now, th.backoff_window_min)
    dwell = th.backoff_base_min * (2 ** recent)
    return min(dwell, th.backoff_cap_min)


def backoff_remaining_minutes(perf_swap_events: list[str], now: datetime, th: PerfThresholds) -> float:
    """Minutes still to wait before another perf swap is allowed (0 = clear)."""
    if not perf_swap_events:
        return 0.0
    last = _parse_iso(perf_swap_events[-1])
    if last is None:
        return 0.0
    # Dwell is computed from swaps *before* this moment, so exclude the last
    # event itself when counting history for its own dwell requirement.
    prior = perf_swap_events[:-1]
    recent_prior = _events_in_window(prior, last, th.backoff_window_min)
    dwell = min(th.backoff_base_min * (2 ** recent_prior), th.backoff_cap_min)
    elapsed = (now - last).total_seconds() / 60.0
    return max(0.0, dwell - elapsed)


def breaker_tripped(perf_swap_events: Iterable[str], now: datetime, th: PerfThresholds) -> bool:
    return _events_in_window(perf_swap_events, now, th.breaker_window_min) >= th.breaker_max


# ---- the overall verdict --------------------------------------------------


@dataclass
class PerfVerdict:
    want_swap: bool          # sustained-bad fired
    may_swap: bool           # sustained-bad AND backoff clear AND breaker clear
    breaker_tripped: bool
    backoff_remaining_min: float
    bad_count: int
    considered: int
    reason: str


def _gate(
    want: bool,
    bad: int,
    considered: int,
    label: str,
    swap_reason: str,
    perf_swap_events: list[str],
    th: PerfThresholds,
    now: datetime,
) -> PerfVerdict:
    """
    Turn a raw "this exit is bad" signal into a swap verdict, applying the shared
    circuit breaker and exponential backoff. `label` describes the signal (e.g.
    "performance", "load") for the ok/holding messages; `swap_reason` is used
    when the swap is actually allowed.
    """
    if not want:
        return PerfVerdict(
            want_swap=False, may_swap=False, breaker_tripped=False,
            backoff_remaining_min=0.0, bad_count=bad, considered=considered,
            reason=f"{label} ok ({bad}/{considered}; need {th.need}/{th.window}).",
        )
    if breaker_tripped(perf_swap_events, now, th):
        remaining = backoff_remaining_minutes(perf_swap_events, now, th)
        return PerfVerdict(
            True, False, True, remaining, bad, considered,
            reason=(
                f"{label} bad ({bad}/{considered}) but circuit breaker tripped "
                f"(>= {th.breaker_max} swaps in {th.breaker_window_min}m) — "
                "holding and alerting instead of thrashing."
            ),
        )
    remaining = backoff_remaining_minutes(perf_swap_events, now, th)
    if remaining > 0:
        return PerfVerdict(
            True, False, False, remaining, bad, considered,
            reason=(
                f"{label} bad ({bad}/{considered}) but backoff holding "
                f"{remaining:.0f}m more before another swap is allowed."
            ),
        )
    return PerfVerdict(True, True, False, 0.0, bad, considered, reason=swap_reason)


def evaluate(
    samples: list[PerfSample],
    current_logical_id: str,
    perf_swap_events: list[str],
    th: PerfThresholds,
    now: datetime | None = None,
) -> PerfVerdict:
    now = now or _now()
    want, bad, considered = sustained_bad(samples, current_logical_id, th)
    return _gate(
        want, bad, considered, "performance",
        (
            f"performance sustained-bad ({bad}/{considered} informative samples) — "
            "swapping to the best alternative exit."
        ),
        perf_swap_events, th, now,
    )


# ---- Load%-tier proactive swap (pure) -------------------------------------


def load_tier_overloaded(current_load: int, best_alt_load: int | None, th: PerfThresholds) -> bool:
    """
    Is the current exit overloaded *relative to what's available*? True when its
    Proton Load is at/above the floor AND a viable alternative sits at least
    `load_tier_gap` points lower. The relative gap (not an absolute ceiling) is
    what lets this fire on a merely-busy exit when somewhere clearly better
    exists, while never firing when the whole pool is equally loaded (nowhere
    better to go — swapping would just thrash).
    """
    if best_alt_load is None:
        return False
    return current_load >= th.load_tier_floor and (current_load - best_alt_load) >= th.load_tier_gap


def sustained_overloaded(
    load_history: list[dict], logical_id: str, th: PerfThresholds
) -> tuple[bool, int, int]:
    """
    Hysteresis over recent load-tier observations for the current exit: overloaded
    in >= `need` of the last `window`. Each history item is
    ``{"logical_id": str, "overloaded": bool}``. Returns
    ``(is_sustained, overloaded_count, considered)``.
    """
    mine = [h for h in load_history if h.get("logical_id") == logical_id]
    window = mine[-th.window:]
    over = sum(1 for h in window if h.get("overloaded"))
    return (len(window) >= th.need and over >= th.need, over, len(window))


def evaluate_load_tier(
    load_history: list[dict],
    current_logical_id: str,
    current_load: int,
    best_alt_load: int | None,
    perf_swap_events: list[str],
    th: PerfThresholds,
    now: datetime | None = None,
) -> PerfVerdict:
    now = now or _now()
    want, over, considered = sustained_overloaded(load_history, current_logical_id, th)
    gap = (current_load - best_alt_load) if best_alt_load is not None else 0
    return _gate(
        want, over, considered, "load",
        (
            f"load sustained-high: current exit at {current_load}% Load with an "
            f"exit {gap} points lower available — proactively swapping before "
            "throughput collapses."
        ),
        perf_swap_events, th, now,
    )


# ---- cooldown bookkeeping (pure) ------------------------------------------


def prune_cooldown(cooldown: dict[str, str], now: datetime, th: PerfThresholds) -> dict[str, str]:
    cutoff = now - timedelta(minutes=th.cooldown_min)
    keep: dict[str, str] = {}
    for lid, iso in cooldown.items():
        ts = _parse_iso(iso)
        if ts and ts >= cutoff:
            keep[lid] = iso
    return keep


def cooled_down_ids(cooldown: dict[str, str], now: datetime, th: PerfThresholds) -> set[str]:
    return set(prune_cooldown(cooldown, now, th).keys())
