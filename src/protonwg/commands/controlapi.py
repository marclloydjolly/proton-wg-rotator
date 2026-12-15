"""`protonwg control-api` — FastAPI control API (rotate/speedtest + web app).

Long-running; deploy under systemd, bound to loopback and published via
`tailscale serve`. The allowed Tailscale login comes from (in precedence):
`--allowed-login`, `$PROTONWG_TS_LOGIN`, or `allowed_login` in
`state/control.toml`.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from ..paths import ProjectPaths


def _resolve_allowed_login(args: argparse.Namespace, paths: ProjectPaths) -> str | None:
    if args.allowed_login:
        return args.allowed_login
    env = os.environ.get("PROTONWG_TS_LOGIN")
    if env:
        return env
    if paths.control_config.exists():
        try:
            import tomllib  # stdlib 3.11+; kept lazy so the CLI imports on 3.10
            data = tomllib.loads(paths.control_config.read_text())
            login = data.get("allowed_login")
            if login:
                return str(login)
        except (ImportError, ValueError, OSError):
            return None
    return None


def run(args: argparse.Namespace) -> int:
    import uvicorn

    from ..controlapi import create_app

    paths = ProjectPaths.from_root(args.project_root)
    allowed_login = _resolve_allowed_login(args, paths)
    if not allowed_login and not args.dev_allow_local:
        print(
            "No allowed Tailscale login configured. Set one via --allowed-login, "
            "$PROTONWG_TS_LOGIN, or allowed_login in state/control.toml "
            "(or pass --dev-allow-local for loopback-only testing).",
            file=sys.stderr,
        )
        return 1

    app = create_app(
        project_root=Path(args.project_root),
        iface=args.interface,
        allowed_login=allowed_login or "",
        dev_allow_local=args.dev_allow_local,
        rotate_cooldown_s=args.rotate_cooldown,
    )
    print(
        f"protonwg control-api listening on http://{args.bind_host}:{args.bind_port} "
        f"(iface={args.interface}, login={allowed_login or '<dev-local>'}, "
        f"publish via: tailscale serve --bg --https=443 http://127.0.0.1:{args.bind_port})",
        file=sys.stderr,
    )
    uvicorn.run(app, host=args.bind_host, port=args.bind_port, log_level="info")
    return 0


def add_subparser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "control-api",
        help="Run the FastAPI control API + web app (loopback; publish via tailscale serve).",
    )
    p.add_argument("--bind-host", default="127.0.0.1",
                   help="Bind address. Keep this loopback — Tailscale serve is the only ingress.")
    p.add_argument("--bind-port", type=int, default=8788)
    p.add_argument("--interface", default="wg0", help="WG interface to inspect.")
    p.add_argument("--allowed-login", default=None,
                   help="Tailscale login allowed to use the API (overrides env/config).")
    p.add_argument("--rotate-cooldown", type=int, default=60,
                   help="Minimum seconds between forced rotations (default 60).")
    p.add_argument("--dev-allow-local", action="store_true",
                   help="Allow unauthenticated loopback callers (local testing only).")
    p.set_defaults(func=run)
