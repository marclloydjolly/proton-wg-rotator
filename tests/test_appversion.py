"""Self-healing app-version probe logic."""
from protonwg.appversion import (
    ver_tuple,
    candidate_versions,
    candidate_appversions,
    FALLBACK_APPVERSIONS,
    VERSION_REJECTED_MARKERS,
)


def test_ver_tuple_parses_and_orders():
    assert ver_tuple("linux-vpn@4.19.1") == (4, 19, 1)
    assert ver_tuple("garbage") == ()
    assert ver_tuple("windows-vpn@5.0.0") == (5, 0, 0)
    assert ver_tuple("Other") == ()           # no version tuple; can't be ordered
    assert ver_tuple("linux-vpn@4.20.0") > ver_tuple("linux-vpn@4.19.9")


def test_candidates_cover_next_patch_and_minor():
    c = candidate_versions("linux-vpn@4.19.1")
    assert c[0] == "linux-vpn@4.19.2"          # next patch probed first
    assert "linux-vpn@4.20.0" in c             # and the next minor
    assert "linux-vpn@4.19.1" not in c         # never re-probe the rejected one
    assert all(ver_tuple(v) > (4, 19, 1) for v in c)  # every candidate strictly newer


def test_candidates_handle_unparseable():
    assert candidate_versions("weird-no-at") == []


def test_markers():
    assert "no longer supported" in VERSION_REJECTED_MARKERS


# ---- slug fallback (survives a whole-slug deprecation) --------------------


def test_appversion_candidates_try_versions_then_other_slugs():
    c = candidate_appversions("windows-vpn@5.0.0")
    # Same-slug version bumps come first (the common case)...
    assert c[0] == "windows-vpn@5.0.1"
    # ...then the fallback slugs (the whole-slug-retired case).
    assert "macos-vpn@5.0.0" in c
    assert "Other" in c
    vi = c.index("windows-vpn@5.0.1")
    assert vi < c.index("macos-vpn@5.0.0")     # versions before cross-slug fallbacks


def test_appversion_candidates_never_reprobe_current():
    # The current identity must never appear, even though it's a fallback entry.
    assert "windows-vpn@5.0.0" not in candidate_appversions("windows-vpn@5.0.0")


def test_appversion_candidates_from_dead_slug_reach_live_slugs():
    # Starting from the retired linux-vpn slug, the live windows slug is reachable.
    c = candidate_appversions("linux-vpn@4.19.1")
    assert "windows-vpn@5.0.0" in c
    assert c.count("Other") == 1               # deduped


def test_appversion_candidates_from_other_still_offer_fallbacks():
    # "Other" has no version to bump, so we go straight to the fallback slugs.
    c = candidate_appversions("Other")
    assert "windows-vpn@5.0.0" in c
    assert "Other" not in c                    # don't re-probe current
    assert FALLBACK_APPVERSIONS[0] == "windows-vpn@5.0.0"
