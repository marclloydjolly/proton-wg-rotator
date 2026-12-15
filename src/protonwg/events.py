"""
Append-only JSONL event logs for the control API.

Three logs live under ``state/`` (see :class:`protonwg.paths.ProjectPaths`):

* ``rotations.jsonl`` — every exit change, manual or automatic, so ``/rotations``
  can show real history instead of just the last swap.
* ``speedtests.jsonl`` — every on-demand speedtest result, for ``/speedtests`` and
  the web app's chart.
* ``audit.jsonl`` — every manual, side-effecting action (who, what, when, result).

Design:
* One compact JSON object per line, append-only. Appends are atomic for small
  records on local filesystems (a single ``write()`` under the POSIX
  ``O_APPEND`` guarantee), which is all we need — many readers, occasional
  single writer, no rewrites.
* After the first create we hand the file back to the state-dir owner (the
  services append as root), mirroring every other state writer.
* Reads return the most-recent ``limit`` records, newest-first, and never raise
  on a missing file or a half-written trailing line.

Everything here is pure/IO-only and unit-tested.
"""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._fsutil import chown_to_parent_owner


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def append_event(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    """
    Append one record (a ``ts`` is added if absent) to ``path`` as a JSON line.
    Returns the stored record. Creates the file 0644 and hands ownership back to
    the state-dir owner on first create.
    """
    record = dict(record)
    record.setdefault("ts", _now_iso())
    path.parent.mkdir(parents=True, exist_ok=True)
    existed = path.exists()
    line = json.dumps(record, default=str, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
    if not existed:
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            pass
        chown_to_parent_owner(path)
    return record


def read_tail(path: Path, limit: int = 100) -> list[dict[str, Any]]:
    """
    Return up to ``limit`` most-recent records, newest-first. Missing file → [].
    A malformed trailing line (e.g. an interrupted append) is skipped rather than
    raising.
    """
    if limit <= 0 or not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
        if len(out) >= limit:
            break
    return out
