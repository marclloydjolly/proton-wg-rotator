"""Tests for measured-performance swapping: probe parsing, bad-sample
classification, hysteresis, exponential backoff, the circuit breaker, and the
force_swap branch in decide()."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from protonwg import perf
from protonwg.hotloop import HotLoopState, Policy, decide
from protonwg.library import PoolEntry


TH = perf.PerfThresholds()
NOW = datetime(2026, 12, 2, 18, 0, tzinfo=timezone.utc)


# ---- ping parsing ---------------------------------------------------------

GOOD_PING = """\
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
16 packets transmitted, 16 received, 0% packet loss, time 7500ms
rtt min/avg/max/mdev = 48.246/57.219/64.414/5.074 ms
"""

LOSSY_PING = """\
--- 1.1.1.1 ping statistics ---
16 packets transmitted, 13 received, 18% packet loss, time 7600ms
rtt min/avg/max/mdev = 60.1/310.5/900.2/120.0 ms
"""

DEAD_PING = """\
--- 1.1.1.1 ping statistics ---
16 packets transmitted, 0 received, 100% packet loss, time 7000ms
"""


def test_parse_ping_good():
    rtt, loss = perf.parse_ping(GOOD_PING)
    assert rtt == 57.219
    assert loss == 0.0


def test_parse_ping_lossy():
    rtt, loss = perf.parse_ping(LOSSY_PING)
    assert rtt == 310.5
    assert loss == 18.0


def test_parse_ping_dead():
    rtt, loss = perf.parse_ping(DEAD_PING)
    assert rtt is None
    assert loss == 100.0


def test_mbit_per_s():
    # 12.5 MB in 1s = 100 Mbit/s
    assert round(perf.mbit_per_s(12_500_000, 1.0)) == 100
    assert perf.mbit_per_s(0, 0) == 0.0
    assert perf.mbit_per_s(100, 0) == 0.0


# ---- classification -------------------------------------------------------


def test_loss_is_bad_even_when_idle():
    assert perf.classify_bad(50.0, loss_pct=10.0, loaded=False, baseline_ms=50.0, th=TH)


def test_idle_high_latency_is_not_counted():
    # The congested-exit trap: idle RTT looks fine, so a non-loaded sample is
    # never 'bad' on latency alone.
    assert not perf.classify_bad(3000.0, loss_pct=0.0, loaded=False, baseline_ms=50.0, th=TH)


def test_loaded_bloat_is_bad_via_floor():
    assert perf.classify_bad(3000.0, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH)


def test_loaded_ok_latency_is_good():
    assert not perf.classify_bad(70.0, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH)


def test_loaded_relative_to_baseline():
    # Baseline 120ms, mult 3 -> ceiling 360ms (above the 250 floor).
    assert not perf.classify_bad(300.0, loss_pct=0.0, loaded=True, baseline_ms=120.0, th=TH)
    assert perf.classify_bad(400.0, loss_pct=0.0, loaded=True, baseline_ms=120.0, th=TH)


def test_loaded_total_loss_is_bad():
    assert perf.classify_bad(None, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH)


# ---- baseline EWMA --------------------------------------------------------


def _sample(logical_id="lidA", rtt=60.0, loss=0.0, loaded=True, bad=False, ts=None):
    return perf.PerfSample(
        ts=(ts or NOW).isoformat(timespec="seconds"),
        logical_id=logical_id,
        rtt_ms=rtt,
        loss_pct=loss,
        load_mbit=50.0 if loaded else 0.0,
        loaded=loaded,
        bad=bad,
    )


def test_baseline_seeds_then_tracks():
    b = perf.update_baseline(None, _sample(rtt=60.0))
    assert b == 60.0
    b2 = perf.update_baseline(b, _sample(rtt=80.0))
    assert 60.0 < b2 < 80.0  # EWMA moved partway


def test_baseline_ignores_idle_and_bad():
    assert perf.update_baseline(60.0, _sample(rtt=5000.0, loaded=False)) == 60.0
    assert perf.update_baseline(60.0, _sample(rtt=5000.0, bad=True)) == 60.0


# ---- hysteresis -----------------------------------------------------------


def test_sustained_needs_3_of_4():
    good = [_sample(bad=False) for _ in range(2)]
    bad = [_sample(bad=True) for _ in range(3)]
    # 3 bad of last 4 loaded -> sustained.
    s, nbad, n = perf.sustained_bad(good + bad, "lidA", TH)
    assert s and nbad >= 3


def test_two_bad_of_four_is_not_sustained():
    seq = [_sample(bad=False), _sample(bad=True), _sample(bad=False), _sample(bad=True)]
    s, nbad, n = perf.sustained_bad(seq, "lidA", TH)
    assert not s


def test_idle_clean_samples_dont_count_toward_window():
    # Four idle *clean* samples -> no signal -> never sustained.
    seq = [_sample(loaded=False, bad=False) for _ in range(4)]
    s, _, n = perf.sustained_bad(seq, "lidA", TH)
    assert not s and n == 0


def test_idle_loss_samples_do_count_toward_window():
    # Regression: a congested exit dropping packets while the probe sees the
    # tunnel idle (load never coincides with the ping burst). classify_bad flags
    # these via loss; they must accumulate toward a swap, not be discarded.
    seq = [_sample(loaded=False, bad=True) for _ in range(4)]
    s, nbad, n = perf.sustained_bad(seq, "lidA", TH)
    assert s and nbad == 4 and n == 4


def test_idle_loss_mixed_with_idle_clean_counts_only_the_bad():
    # Clean idle probes interspersed between lossy ones are skipped (no signal);
    # the three lossy idle samples still reach the 3/4 bar.
    seq = [
        _sample(loaded=False, bad=True),
        _sample(loaded=False, bad=False),
        _sample(loaded=False, bad=True),
        _sample(loaded=False, bad=False),
        _sample(loaded=False, bad=True),
    ]
    s, nbad, n = perf.sustained_bad(seq, "lidA", TH)
    assert s and nbad == 3 and n == 3


def test_recent_window_keeps_loaded_and_bad_skips_idle_clean():
    seq = [
        _sample(loaded=True, bad=False),   # informative (loaded)
        _sample(loaded=False, bad=False),  # skipped (idle clean)
        _sample(loaded=False, bad=True),   # informative (loss)
    ]
    window = perf.recent_for_logical(seq, "lidA", 10)
    assert len(window) == 2
    assert all(s.loaded or s.bad for s in window)


def test_other_logical_samples_ignored():
    mine = [_sample(logical_id="lidA", bad=True) for _ in range(1)]
    other = [_sample(logical_id="lidB", bad=True) for _ in range(3)]
    s, _, _ = perf.sustained_bad(other + mine, "lidA", TH)
    assert not s


# ---- backoff + breaker ----------------------------------------------------


def test_dwell_grows_exponentially():
    assert perf.required_dwell_minutes([], NOW, TH) == 15
    one = [(NOW - timedelta(minutes=5)).isoformat()]
    assert perf.required_dwell_minutes(one, NOW, TH) == 30
    two = [(NOW - timedelta(minutes=m)).isoformat() for m in (40, 5)]
    assert perf.required_dwell_minutes(two, NOW, TH) == 60


def test_dwell_capped():
    many = [(NOW - timedelta(minutes=m)).isoformat() for m in range(1, 20)]
    assert perf.required_dwell_minutes(many, NOW, TH) == TH.backoff_cap_min


def test_backoff_remaining():
    # One swap 5m ago, no prior history -> dwell 15m -> 10m remaining.
    events = [(NOW - timedelta(minutes=5)).isoformat()]
    assert round(perf.backoff_remaining_minutes(events, NOW, TH)) == 10
    # 20m ago -> clear.
    events = [(NOW - timedelta(minutes=20)).isoformat()]
    assert perf.backoff_remaining_minutes(events, NOW, TH) == 0.0


# ---- active-load probe: throughput classification -------------------------


def test_slow_throughput_is_bad_even_with_clean_latency():
    # Congested-but-not-lossy: 4 Mbit under load, no loss, fine RTT -> bad.
    assert perf.classify_bad(
        60.0, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH, throughput_mbit=4.0
    )


def test_healthy_throughput_is_good():
    assert not perf.classify_bad(
        60.0, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH, throughput_mbit=200.0
    )


def test_unknown_throughput_is_ignored():
    # None = probe moved no bytes (endpoint down); throughput says nothing, and
    # with clean latency/loss this must not be judged bad.
    assert not perf.classify_bad(
        60.0, loss_pct=0.0, loaded=True, baseline_ms=50.0, th=TH, throughput_mbit=None
    )


def test_throughput_floor_not_applied_when_unloaded():
    # Not loaded -> we bail before the throughput check regardless of the number.
    assert not perf.classify_bad(
        60.0, loss_pct=0.0, loaded=False, baseline_ms=50.0, th=TH, throughput_mbit=1.0
    )


# ---- Load%-tier proactive swap --------------------------------------------


def test_load_tier_overloaded_fires_on_relative_gap():
    # The real incident: current 64%, best alternative 33% -> move.
    assert perf.load_tier_overloaded(64, 33, TH)


def test_load_tier_not_overloaded_when_gap_small():
    assert not perf.load_tier_overloaded(64, 50, TH)  # gap 14 < 20


def test_load_tier_not_overloaded_below_floor():
    assert not perf.load_tier_overloaded(40, 5, TH)  # below 55% floor


def test_load_tier_no_alternative_is_not_overloaded():
    assert not perf.load_tier_overloaded(90, None, TH)


def _load_hist(logical_id="lidA", overloaded=True, n=1):
    return [{"ts": NOW.isoformat(), "logical_id": logical_id, "overloaded": overloaded} for _ in range(n)]


def test_sustained_overloaded_needs_3_of_4():
    hist = _load_hist(overloaded=False, n=1) + _load_hist(overloaded=True, n=3)
    s, over, n = perf.sustained_overloaded(hist, "lidA", TH)
    assert s and over == 3 and n == 4


def test_sustained_overloaded_not_on_two():
    hist = _load_hist(overloaded=True, n=2) + _load_hist(overloaded=False, n=2)
    s, _, _ = perf.sustained_overloaded(hist, "lidA", TH)
    assert not s


def test_sustained_overloaded_other_logical_ignored():
    hist = _load_hist("lidB", overloaded=True, n=3)
    s, _, n = perf.sustained_overloaded(hist, "lidA", TH)
    assert not s and n == 0


def test_evaluate_load_tier_authorises_when_sustained_and_clear():
    hist = _load_hist(overloaded=True, n=4)
    v = perf.evaluate_load_tier(hist, "lidA", 64, 33, [], TH, now=NOW)
    assert v.want_swap and v.may_swap


def test_evaluate_load_tier_backoff_holds_after_recent_swap():
    hist = _load_hist(overloaded=True, n=4)
    events = [(NOW - timedelta(minutes=5)).isoformat()]
    v = perf.evaluate_load_tier(hist, "lidA", 64, 33, events, TH, now=NOW)
    assert v.want_swap and not v.may_swap and v.backoff_remaining_min > 0


def test_breaker_trips_at_max():
    events = [(NOW - timedelta(minutes=m)).isoformat() for m in (1, 10, 20, 30)]
    assert perf.breaker_tripped(events, NOW, TH)  # 4 in 60m
    assert not perf.breaker_tripped(events[:3], NOW, TH)


# ---- evaluate -------------------------------------------------------------


def test_evaluate_ok_when_not_sustained():
    v = perf.evaluate([_sample(bad=False) for _ in range(4)], "lidA", [], TH, now=NOW)
    assert not v.want_swap and not v.may_swap


def test_evaluate_may_swap_when_clear():
    samples = [_sample(bad=False)] + [_sample(bad=True) for _ in range(3)]
    v = perf.evaluate(samples, "lidA", [], TH, now=NOW)
    assert v.want_swap and v.may_swap and not v.breaker_tripped


def test_evaluate_holds_on_backoff():
    samples = [_sample(bad=False)] + [_sample(bad=True) for _ in range(3)]
    events = [(NOW - timedelta(minutes=5)).isoformat()]  # 10m remaining
    v = perf.evaluate(samples, "lidA", events, TH, now=NOW)
    assert v.want_swap and not v.may_swap and v.backoff_remaining_min > 0


def test_evaluate_breaker_beats_backoff():
    samples = [_sample(bad=False)] + [_sample(bad=True) for _ in range(3)]
    events = [(NOW - timedelta(minutes=m)).isoformat() for m in (1, 10, 20, 30)]
    v = perf.evaluate(samples, "lidA", events, TH, now=NOW)
    assert v.want_swap and not v.may_swap and v.breaker_tripped


# ---- cooldown -------------------------------------------------------------


def test_cooldown_prune_and_ids():
    cd = {
        "lid1": (NOW - timedelta(minutes=5)).isoformat(),
        "lid2": (NOW - timedelta(minutes=45)).isoformat(),  # older than 30m
    }
    ids = perf.cooled_down_ids(cd, NOW, TH)
    assert ids == {"lid1"}


# ---- decide(force_swap=...) ----------------------------------------------


def _entry(i: int) -> PoolEntry:
    return PoolEntry(
        index=i, logical_id=f"lid{i}", logical_name=f"UK#{i}", country="UK",
        city="London", tier=2, features=0, physical_id=f"pid{i}",
        endpoint_ip=f"10.0.0.{i}", endpoint_port=51820, peer_public_key=f"pub{i}",
        config_file=f"configs/gb-lon-{i:02d}.conf",
    )


def _loads(scores: dict[str, float]) -> dict[str, dict]:
    return {lid: {"Score": s, "Load": 30, "Status": 1} for lid, s in scores.items()}


def test_force_swap_moves_off_current_even_if_current_scores_best():
    pool = [_entry(1), _entry(2), _entry(3)]
    # Current (lid1) has the BEST score — score logic would never move. Force must.
    loads = _loads({"lid1": 1.0, "lid2": 2.0, "lid3": 3.0})
    d = decide(pool, loads, "pub1", 10, HotLoopState(), Policy(),
               force_swap=True, force_reason="perf bad")
    assert d.action == "swap"
    assert d.target.logical_id == "lid2"  # best *alternative*, not current
    assert d.reason == "perf bad"


def test_force_swap_respects_exclusions():
    pool = [_entry(1), _entry(2), _entry(3)]
    loads = _loads({"lid1": 1.0, "lid2": 2.0, "lid3": 3.0})
    d = decide(pool, loads, "pub1", 10, HotLoopState(), Policy(),
               exclude_logical_ids={"lid2"}, force_swap=True)
    assert d.action == "swap"
    assert d.target.logical_id == "lid3"  # lid2 excluded, lid1 is current


def test_force_swap_stays_when_no_alternative():
    pool = [_entry(1), _entry(2)]
    loads = _loads({"lid1": 1.0, "lid2": 2.0})
    d = decide(pool, loads, "pub1", 10, HotLoopState(), Policy(),
               exclude_logical_ids={"lid2"}, force_swap=True)
    assert d.action == "stay"
    assert d.target is None


def test_force_swap_still_defers_to_emergency_offline():
    # If the current server is offline, that emergency path should win over a
    # (would-be) forced perf swap — both swap, but via the emergency reason.
    pool = [_entry(1), _entry(2)]
    loads = {"lid1": {"Score": 1.0, "Load": 30, "Status": 0},
             "lid2": {"Score": 2.0, "Load": 30, "Status": 1}}
    d = decide(pool, loads, "pub1", 10, HotLoopState(), Policy(), force_swap=True)
    assert d.action == "emergency_swap"
    assert d.target.logical_id == "lid2"


# ---- state round-trips the new fields ------------------------------------


def test_hotloop_state_persists_perf_fields(tmp_path):
    p = tmp_path / "hotloop.json"
    st = HotLoopState()
    st.perf_samples = [_sample(bad=True).to_dict()]
    st.perf_baselines = {"lidA": 57.2}
    st.perf_swap_events = [NOW.isoformat()]
    st.perf_cooldown = {"lidA": NOW.isoformat()}
    st.save(p)
    back = HotLoopState.load(p)
    assert back.perf_samples and back.perf_samples[0]["bad"] is True
    assert back.perf_baselines == {"lidA": 57.2}
    assert back.perf_swap_events == [NOW.isoformat()]
    assert back.perf_cooldown == {"lidA": NOW.isoformat()}
