"""Pure helpers for the self-healing Proton app-version logic (no proton dep,
so it is unit-testable without the Proton client installed)."""

from __future__ import annotations

# Proton periodically raises the MINIMUM accepted app version and rejects older
# ones with a message containing one of these.
VERSION_REJECTED_MARKERS = (
    "no longer supported",
    "please update",
)

# A light, idempotent GET used only to test whether an app version is accepted.
VERSION_PROBE_ENDPOINT = "/vpn/v1/logicals"

# Proton does not only raise a slug's minimum version — it can retire an entire
# client *slug*. In Dec 2026 it force-deprecated "linux-vpn@" wholesale: every
# version, including absurd ones like 5.0.0, returned "no longer supported".
# Bumping the version within a dead slug can never recover from that, so when
# version bumps are exhausted the healer falls back to other official client
# identities Proton still honours. These are tried in order; the first the API
# accepts wins. "Other" is the library's generic non-official identifier and is
# always accepted (last resort — it keeps the tunnel alive even if it yields
# thinner data). Versions are set high to leave headroom above the live floor.
FALLBACK_APPVERSIONS = (
    "windows-vpn@5.0.0",
    "macos-vpn@5.0.0",
    "android-vpn@5.0.0",
    "ios-vpn@5.0.0",
    "Other",
)


def ver_tuple(appversion: str) -> tuple[int, ...]:
    """Parse 'linux-vpn@4.19.1' -> (4, 19, 1); () if unparseable."""
    try:
        return tuple(int(x) for x in appversion.split("@", 1)[1].split("."))
    except (ValueError, IndexError):
        return ()


def candidate_versions(current: str, *, minor_span: int = 4, patch_span: int = 8) -> list[str]:
    """Versions to probe when `current` is rejected: higher patches of the same
    minor, then low patches of the next few minors. Proton bumps are small while
    we stay current, so the accepted version is normally within the first few."""
    try:
        prefix, ver = current.split("@", 1)
        major, minor, patch = (int(x) for x in ver.split("."))
    except (ValueError, IndexError):
        return []
    out = [f"{prefix}@{major}.{minor}.{p}" for p in range(patch + 1, patch + 1 + patch_span)]
    for m in range(minor + 1, minor + 1 + minor_span):
        out += [f"{prefix}@{major}.{m}.{p}" for p in range(0, 6)]
    return out


def candidate_appversions(current: str) -> list[str]:
    """Full heal sequence when `current` is rejected: first higher versions of
    the *same* slug (the common case — Proton nudged the minimum up), then the
    fallback slugs (the rarer, nastier case — Proton retired the slug entirely).

    Deduped, order-preserving, and `current` itself is never re-probed. Version
    bumps use a trimmed span so a dead-slug failure reaches the fallbacks after
    a bounded number of probes rather than dozens.
    """
    seq: list[str] = candidate_versions(current, minor_span=2, patch_span=5)
    seq += [c for c in FALLBACK_APPVERSIONS]
    seen: set[str] = {current}
    out: list[str] = []
    for c in seq:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out
