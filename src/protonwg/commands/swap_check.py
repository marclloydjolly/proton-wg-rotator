"""`protonwg swap-check` — timer-fired decide+maybe-swap."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone

from ..hotloop import (
    HotLoopState,
    Policy,
    decide,
    execute_swap,
    fetch_loads,
    get_current_peer_pubkey,
    get_handshake_age_seconds,
    get_tunnel_snapshot,
    rank_pool,
)
from ..events import append_event
from ..library import Library
from ..notifier import (
    SwapReport,
    current_hostname,
    load_config,
    safe_send_swap,
)
from ..paths import ProjectPaths
from .. import perf as perfmod


def _log_rotation(paths: ProjectPaths, decision, result, trigger: str) -> None:
    """Append an automatic rotation to rotations.jsonl so /rotations shows it."""
    try:
        append_event(
            paths.rotations_log,
            {
                "source": "auto",
                "trigger": trigger,  # "score" | "perf"
                "ok": result.ok,
                "from_logical": decision.current_entry.logical_name if decision.current_entry else None,
                "to_logical": decision.target.logical_name if decision.target else None,
                "to_ip": decision.target.endpoint_ip if decision.target else None,
                "result": "ok" if result.ok else ("rolled_back" if result.rolled_back else "failed"),
                "reason": decision.reason,
            },
        )
    except Exception:  # noqa: BLE001 — logging must never break a swap
        pass


def _to_swap_report(decision, result, host) -> SwapReport:
    """Flatten Decision + SwapResult into the notifier's SwapReport shape."""
    top = []
    for c in decision.ranked[:5]:
        top.append(
            (
                c.entry.logical_name,
                c.metrics.score,
                c.metrics.load,
                c.entry.endpoint_ip,
                c.is_current,
            )
        )
    before_name = decision.current_entry.logical_name if decision.current_entry else "<not in pool>"
    before_ip = decision.current_entry.endpoint_ip if decision.current_entry else "unknown"
    before_score = decision.current_metrics.score if decision.current_metrics else None
    before_load = decision.current_metrics.load if decision.current_metrics else None
    target = decision.target
    target_metrics = decision.target_metrics
    assert target is not None and target_metrics is not None, "swap report needs a target"
    return SwapReport(
        host=host,
        when=datetime.now(timezone.utc),
        action=decision.action,
        reason=decision.reason,
        before_name=before_name,
        before_ip=before_ip,
        before_score=before_score,
        before_load=before_load,
        before_handshake_age_s=decision.current_handshake_age_s,
        after_name=target.logical_name,
        after_ip=target.endpoint_ip,
        after_score=target_metrics.score,
        after_load=target_metrics.load,
        improvement=decision.improvement,
        result_ok=result.ok,
        rolled_back=result.rolled_back,
        error=result.error,
        duration_ms=result.duration_ms,
        handshake_age_after_s=result.handshake_age_after_s,
        top_candidates=top,
    )


def run(args: argparse.Namespace) -> int:
    paths = ProjectPaths.from_root(args.project_root)
    if not paths.library_file.exists():
        print(f"{paths.library_file} missing. Run `protonwg init` first.", file=sys.stderr)
        return 1
    lib = Library.load(paths.library_file)
    state = HotLoopState.load(paths.hotloop_state)
    policy = Policy(
        min_improvement=args.min_improvement / 100.0,
        min_interval_minutes=args.min_interval_minutes,
        interface=args.interface,
    )

    current_pubkey = get_current_peer_pubkey(policy.interface)
    handshake_age = get_handshake_age_seconds(policy.interface)

    from ..api import ProtonClient

    client = ProtonClient(paths.session_file)
    if not client.is_logged_in():
        print(
            "Not logged in. Run `protonwg login` first.",
            file=sys.stderr,
        )
        return 1

    try:
        loads = fetch_loads(client)
    except Exception as exc:
        print(f"Failed to fetch live server metrics: {exc}", file=sys.stderr)
        return 1

    # ---- measured-performance swap (perf.py) --------------------------------
    # Proton's Score/Load can look healthy while the exit actually delivers
    # multi-second latency-under-load. Probe reality; swap if it's sustained-bad,
    # with hysteresis + exponential backoff so we never flip-flop.
    perf_rc = _maybe_perf_swap(
        args, paths, lib, state, policy, loads, current_pubkey, handshake_age
    )
    if perf_rc is not None:
        return perf_rc

    decision = decide(lib.pool, loads, current_pubkey, handshake_age, state, policy)

    # Log one line per candidate so journalctl shows the full picture.
    print(f"[{decision.action.upper()}] {decision.reason}")
    if decision.current_entry and decision.current_metrics:
        print(
            f"  current : {decision.current_entry.logical_name} "
            f"score={decision.current_metrics.score:.2f} "
            f"load={decision.current_metrics.load}% "
            f"handshake={handshake_age}s ago"
        )
    if decision.target and decision.target_metrics:
        print(
            f"  target  : {decision.target.logical_name} "
            f"score={decision.target_metrics.score:.2f} "
            f"load={decision.target_metrics.load}%"
        )

    if decision.action in ("stay", "error"):
        return 0 if decision.action == "stay" else 1

    if args.dry_run:
        print("(--dry-run: not actually swapping)")
        return 0

    # Execute.
    result = execute_swap(decision.target, paths.root, policy)

    # Update state.
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    state.last_swap_at = now_iso
    state.last_swap_target_logical = decision.target.logical_name
    state.last_swap_result = "ok" if result.ok else ("rolled_back" if result.rolled_back else "failed")
    state.swap_count_total += 1
    state.save(paths.hotloop_state)
    _log_rotation(paths, decision, result, trigger="score")

    # Email.
    cfg = load_config(paths.notify_config)
    report = _to_swap_report(decision, result, current_hostname())
    safe_send_swap(cfg, report)

    if result.ok:
        print(
            f"SWAP OK -> {decision.target.logical_name} "
            f"({decision.target.endpoint_ip}) handshake {result.handshake_age_after_s}s "
            f"duration {result.duration_ms}ms"
        )
        return 0
    if result.rolled_back:
        print(f"SWAP ROLLED BACK: {result.error}", file=sys.stderr)
        return 2
    print(f"SWAP FAILED (no rollback): {result.error}", file=sys.stderr)
    return 3


def _logical_id_for_pubkey(pool, pubkey: str | None) -> str | None:
    if not pubkey:
        return None
    for entry in pool:
        if entry.peer_public_key == pubkey:
            return entry.logical_id
    return None


def _thresholds_from_args(args: argparse.Namespace) -> perfmod.PerfThresholds:
    return perfmod.PerfThresholds(
        loss_pct=args.perf_loss_pct,
        rtt_floor_ms=args.perf_rtt_floor_ms,
        rtt_mult=args.perf_rtt_mult,
        load_min_mbit=args.perf_load_min_mbit,
        active_min_mbit=args.perf_active_min_mbit,
        load_tier_floor=args.perf_load_tier_floor,
        load_tier_gap=args.perf_load_tier_gap,
        window=args.perf_window,
        need=args.perf_need,
        backoff_base_min=args.perf_backoff_base_min,
        backoff_cap_min=args.perf_backoff_cap_min,
        backoff_window_min=args.perf_backoff_window_min,
        breaker_max=args.perf_breaker_max,
        breaker_window_min=args.perf_breaker_window_min,
        cooldown_min=args.perf_cooldown_min,
    )


def _take_perf_sample(
    args: argparse.Namespace, logical_id: str, th: perfmod.PerfThresholds, baseline: float | None
) -> perfmod.PerfSample:
    """
    Probe the current exit. Two modes:

    * **Active (default):** pull a small bounded download through the tunnel while
      pinging concurrently, so throughput *and* latency-under-load are measured
      every tick — not just when the user happens to be downloading. Throughput
      is the signal that catches a congested-but-not-lossy (slow) exit.
    * **Passive (``--perf-active-disable``):** the original counter-bracketed ICMP
      burst — a sample only counts as loaded if organic traffic happened to flow.
    """
    before = get_tunnel_snapshot(args.interface)
    t0 = time.time()
    throughput_mbit: float | None = None
    if not args.perf_active_disable:
        url = f"{args.perf_active_url}{args.perf_active_bytes}"
        rtt, loss, throughput_mbit = perfmod.active_probe(
            args.perf_anchor,
            url,
            max_seconds=args.perf_active_max_seconds,
            ping_count=args.perf_ping_count,
            ping_interval=args.perf_ping_interval,
            ping_timeout=args.perf_ping_timeout,
        )
    else:
        rtt, loss = perfmod.probe_latency(
            args.perf_anchor,
            count=args.perf_ping_count,
            interval=args.perf_ping_interval,
            timeout=args.perf_ping_timeout,
        )
    elapsed = max(time.time() - t0, 0.001)
    after = get_tunnel_snapshot(args.interface)

    if throughput_mbit is not None:
        # The active pull is the authoritative load figure; it also means the
        # ping overlapped real traffic, so this sample is genuinely loaded.
        load_mbit = throughput_mbit
        loaded = True
    else:
        # Passive mode, or the active pull moved no bytes: fall back to the
        # organic byte-counter delta over the probe window.
        load_mbit = 0.0
        if None not in (before.rx_bytes, before.tx_bytes, after.rx_bytes, after.tx_bytes):
            delta = (after.rx_bytes - before.rx_bytes) + (after.tx_bytes - before.tx_bytes)
            load_mbit = perfmod.mbit_per_s(max(delta, 0), elapsed)
        loaded = load_mbit >= th.load_min_mbit
    bad = perfmod.classify_bad(rtt, loss, loaded, baseline, th, throughput_mbit=throughput_mbit)
    return perfmod.PerfSample(
        ts=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        logical_id=logical_id,
        rtt_ms=rtt,
        loss_pct=loss,
        load_mbit=load_mbit,
        loaded=loaded,
        bad=bad,
    )


def _maybe_perf_swap(
    args, paths, lib, state, policy, loads, current_pubkey, handshake_age
) -> int | None:
    """
    Probe real performance and, if it's sustained-bad, force a swap. Returns an
    exit code when it owns the tick (executed a swap), else None to fall through
    to the normal Proton-score decision.
    """
    if args.perf_disable:
        return None
    # Perf logic only applies to a healthy, in-pool current exit. Bootstrap /
    # emergency / not-in-pool cases belong to the score path below.
    current_lid = _logical_id_for_pubkey(lib.pool, current_pubkey)
    if current_lid is None or handshake_age is None:
        return None

    th = _thresholds_from_args(args)
    now = datetime.now(timezone.utc)

    # Probe + record.
    baseline = state.perf_baselines.get(current_lid)
    sample = _take_perf_sample(args, current_lid, th, baseline)
    samples = [perfmod.PerfSample.from_dict(d) for d in state.perf_samples]
    samples.append(sample)
    samples = samples[-40:]  # bound history
    state.perf_samples = [s.to_dict() for s in samples]
    new_baseline = perfmod.update_baseline(baseline, sample)
    if new_baseline is not None:
        state.perf_baselines[current_lid] = round(new_baseline, 2)
    state.perf_cooldown = perfmod.prune_cooldown(state.perf_cooldown, now, th)

    perf_verdict = perfmod.evaluate(samples, current_lid, state.perf_swap_events, th, now=now)

    # ---- Load%-tier proactive signal (Proton's advertised Load) -------------
    # Early warning: if our exit is busy *and* a clearly-less-loaded exit exists,
    # move before throughput even collapses. Shares the same backoff/breaker.
    cooled = perfmod.cooled_down_ids(state.perf_cooldown, now, th)
    ranked = rank_pool(lib.pool, loads, current_pubkey)
    current_load: int | None = None
    alt_loads: list[int] = []
    for c in ranked:
        if c.is_current:
            current_load = c.metrics.load
        elif c.entry.logical_id not in cooled and c.metrics.status > 0:
            alt_loads.append(c.metrics.load)
    best_alt = min(alt_loads) if alt_loads else None

    load_verdict = None
    if not args.perf_load_tier_disable and current_load is not None:
        overloaded = perfmod.load_tier_overloaded(current_load, best_alt, th)
        state.perf_load_history = (
            state.perf_load_history
            + [{"ts": now.isoformat(timespec="seconds"), "logical_id": current_lid, "overloaded": overloaded}]
        )[-40:]
        load_verdict = perfmod.evaluate_load_tier(
            state.perf_load_history, current_lid, current_load, best_alt,
            state.perf_swap_events, th, now=now,
        )
    state.save(paths.hotloop_state)

    # Prefer a verdict that authorises a swap, then one that merely wants one.
    candidates = [v for v in (perf_verdict, load_verdict) if v is not None]
    verdict = (
        next((v for v in candidates if v.may_swap), None)
        or next((v for v in candidates if v.want_swap), None)
        or perf_verdict
    )
    load_triggered = verdict is load_verdict

    load_tag = f"{sample.load_mbit:.0f}Mbit" if sample.loaded else "idle"
    rtt_tag = f"{sample.rtt_ms:.0f}ms" if sample.rtt_ms is not None else "no-reply"
    protonload_tag = f"{current_load}%" if current_load is not None else "?"
    bestalt_tag = f"{best_alt}%" if best_alt is not None else "none"
    print(
        f"[PERF] probe rtt={rtt_tag} loss={sample.loss_pct:.0f}% thru={load_tag} "
        f"bad={sample.bad} | protonload={protonload_tag} best_alt={bestalt_tag} "
        f":: {verdict.reason}"
    )

    if not verdict.want_swap:
        return None

    if verdict.breaker_tripped:
        # Don't thrash. Log loudly (journald) and let the score path — which
        # will almost certainly stay — run normally. Mirrors health-check's
        # chronic-instability breaker, which also logs rather than emails.
        print(f"[PERF] CIRCUIT BREAKER: {verdict.reason}", file=sys.stderr)
        return None

    if not verdict.may_swap:
        # Sustained-bad but backoff is holding; fall through (score path stays).
        return None

    if args.dry_run:
        print(f"(--dry-run: would perf-swap away from {current_lid})")
        return 0

    # Force a swap to the best live alternative, excluding perf-cooled exits.
    exclude = set(cooled)
    if load_triggered and current_load is not None:
        # A load-driven swap must actually land somewhere less loaded; exclude
        # any exit that isn't materially lower-load than where we are, so we can
        # never "swap" sideways onto an equally-busy exit.
        for c in ranked:
            if not c.is_current and (current_load - c.metrics.load) < th.load_tier_gap:
                exclude.add(c.entry.logical_id)
    force_policy = Policy(min_improvement=0.0, min_interval_minutes=0, interface=policy.interface)
    decision = decide(
        lib.pool, loads, current_pubkey, handshake_age, state, force_policy,
        now=now, exclude_logical_ids=exclude, force_swap=True, force_reason=verdict.reason,
    )
    print(f"[PERF] [{decision.action.upper()}] {decision.reason}")
    if decision.action != "swap" or decision.target is None:
        return 0  # no alternative; stayed

    result = execute_swap(decision.target, paths.root, policy)

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    state.last_swap_at = now_iso
    state.last_swap_target_logical = decision.target.logical_name
    state.last_swap_result = "ok" if result.ok else ("rolled_back" if result.rolled_back else "failed")
    state.swap_count_total += 1
    if result.ok:
        # Only a real swap counts toward backoff/breaker, and only then do we
        # cool down the exit we left so we can't bounce straight back.
        state.perf_swap_events = (state.perf_swap_events + [now_iso])[-50:]
        state.perf_cooldown[current_lid] = now_iso
    state.save(paths.hotloop_state)
    _log_rotation(paths, decision, result, trigger="perf")

    cfg = load_config(paths.notify_config)
    report = _to_swap_report(decision, result, current_hostname())
    report.reason = f"[perf swap] {report.reason}"
    safe_send_swap(cfg, report)

    if result.ok:
        print(
            f"PERF SWAP OK -> {decision.target.logical_name} "
            f"({decision.target.endpoint_ip}) handshake {result.handshake_age_after_s}s "
            f"duration {result.duration_ms}ms"
        )
        return 0
    if result.rolled_back:
        print(f"PERF SWAP ROLLED BACK: {result.error}", file=sys.stderr)
        return 2
    print(f"PERF SWAP FAILED (no rollback): {result.error}", file=sys.stderr)
    return 3


def add_subparser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "swap-check",
        help="Check /vpn/loads and swap wg0 to the best pool entry if warranted.",
    )
    p.add_argument("--interface", default="wg0")
    p.add_argument(
        "--min-improvement",
        type=float,
        default=20.0,
        help="Minimum %% score improvement required to swap (default 20).",
    )
    p.add_argument(
        "--min-interval-minutes",
        type=int,
        default=30,
        help="Minimum minutes between swaps (default 30).",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the decision but do not actually swap.",
    )
    # ---- measured-performance swapping (perf.py) --------------------------
    g = p.add_argument_group(
        "performance-aware swapping",
        "Probe real latency/loss-under-load and swap off a genuinely bad exit "
        "even when Proton's Score looks fine. Hysteresis + exponential backoff "
        "prevent tunnel flip-flop. Defaults are the 'balanced' profile.",
    )
    g.add_argument("--perf-disable", action="store_true",
                   help="Turn off performance-based swapping (score-only, legacy behaviour).")
    g.add_argument("--perf-anchor", default="1.1.1.1",
                   help="Host to ping through the tunnel for the probe (default 1.1.1.1).")
    g.add_argument("--perf-ping-count", type=int, default=16,
                   help="ICMP echoes per probe burst (default 16).")
    g.add_argument("--perf-ping-interval", type=float, default=0.5,
                   help="Seconds between echoes; count*interval is the load window (default 0.5).")
    g.add_argument("--perf-ping-timeout", type=int, default=2,
                   help="Per-echo timeout seconds (default 2).")
    g.add_argument("--perf-loss-pct", type=float, default=3.0,
                   help="A probe is bad if packet loss exceeds this %% (default 3).")
    g.add_argument("--perf-rtt-floor-ms", type=float, default=250.0,
                   help="Loaded RTT above this (ms) is bad regardless of baseline (default 250).")
    g.add_argument("--perf-rtt-mult", type=float, default=3.0,
                   help="Loaded RTT above baseline*mult is also bad (default 3).")
    g.add_argument("--perf-load-min-mbit", type=float, default=2.0,
                   help="Probe window counts as 'loaded' above this throughput (default 2).")
    g.add_argument("--perf-window", type=int, default=4,
                   help="Hysteresis: how many recent loaded samples to consider (default 4).")
    g.add_argument("--perf-need", type=int, default=3,
                   help="Hysteresis: bad samples required within the window to swap (default 3).")
    g.add_argument("--perf-backoff-base-min", type=int, default=15,
                   help="Base minutes between performance swaps (default 15).")
    g.add_argument("--perf-backoff-cap-min", type=int, default=120,
                   help="Cap on the exponential backoff interval (default 120).")
    g.add_argument("--perf-backoff-window-min", type=int, default=180,
                   help="Window over which recent perf swaps grow the backoff (default 180).")
    g.add_argument("--perf-breaker-max", type=int, default=4,
                   help="Circuit breaker: halt perf swaps past this many in the window (default 4).")
    g.add_argument("--perf-breaker-window-min", type=int, default=60,
                   help="Circuit-breaker window in minutes (default 60).")
    g.add_argument("--perf-cooldown-min", type=int, default=30,
                   help="Exclude a swapped-away-from exit from re-selection this long (default 30).")
    # ---- active-load probe (ground-truth throughput) ----------------------
    g.add_argument("--perf-active-disable", action="store_true",
                   help="Don't generate a small probe load; measure only organic traffic "
                        "(latency/loss only, legacy passive behaviour).")
    g.add_argument("--perf-active-url",
                   default="https://speed.cloudflare.com/__down?bytes=",
                   help="Base URL for the bounded download probe; the byte count is appended.")
    g.add_argument("--perf-active-bytes", type=int, default=8_000_000,
                   help="Bytes to pull per active probe — the cost bound (default 8 MB).")
    g.add_argument("--perf-active-max-seconds", type=int, default=8,
                   help="Hard time cap on the active probe download (default 8s).")
    g.add_argument("--perf-active-min-mbit", type=float, default=15.0,
                   help="Measured active-probe throughput below this (Mbit/s) is bad — "
                        "catches a congested-but-not-lossy slow exit (default 15).")
    # ---- Load%-tier proactive swap (Proton's advertised Load) -------------
    g.add_argument("--perf-load-tier-disable", action="store_true",
                   help="Don't proactively swap off a high-Load exit when a much "
                        "lighter one is available.")
    g.add_argument("--perf-load-tier-floor", type=int, default=55,
                   help="Only consider the current exit overloaded at/above this Proton "
                        "Load %% (default 55).")
    g.add_argument("--perf-load-tier-gap", type=int, default=20,
                   help="Proactively swap only if an alternative is at least this many "
                        "Load points lower (default 20).")
    p.set_defaults(func=run)
