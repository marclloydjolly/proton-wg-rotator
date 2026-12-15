# Control API + Home-Screen web app

`protonwg control-api` is a FastAPI service that lets you **inspect and drive** the
rotator — including triggering rotations and speedtests on demand — and serves a
small add-to-Home-Screen web app. It is published **only over Tailscale** and
authenticated by the caller's Tailscale identity.

It complements the read-mostly [`protonwg api`](../README.md#http-api-v030) (the
stdlib LAN API); the control API is the one you expose to your phone.

## Security model (read this first)

- The service **binds `127.0.0.1` only**. Its sole ingress is `tailscale serve`,
  which terminates HTTPS inside your tailnet and injects a **trusted**
  `Tailscale-User-Login` header identifying the caller.
- Every endpoint except `GET /health` requires that header to equal the
  configured `allowed_login`. Because nothing but `tailscale serve` on loopback
  can reach the port, the header can't be forged by a remote client.
- **Never bind this to a LAN or public address** — doing so would let anyone on
  that network send a fake `Tailscale-User-Login` header and impersonate you.

## Endpoints

| Method | Path | Notes |
| ------ | ---- | ----- |
| GET  | `/health` | Public liveness probe. |
| GET  | `/status` | Full state snapshot (current exit, pool+live scores, cert). |
| GET  | `/speedtests?limit=N` | Recent speedtest results, newest first. |
| GET  | `/rotations?limit=N` | Rotation history (manual + automatic), newest first. |
| GET  | `/jobs/{id}` | Progress/result of an async job. |
| POST | `/rotate` | Body `{"server": "UK#879"}` optional; else best available. 202 + `{job_id}`. |
| POST | `/speedtest` | 202 + `{job_id}`. |
| GET  | `/` , `/static/*` | The web app. |

Action semantics:

- **One job at a time, globally** — a second action while one is running returns
  `409` (so the UI shows "busy" instead of racing `wg0`).
- **Forced-rotation cooldown** — `/rotate` returns `429` + `Retry-After` within
  `--rotate-cooldown` seconds (default 60) of the last manual rotation.
- **Audit log** — every manual action is appended to `state/audit.jsonl`
  (`{ts, login, action, params, job_id, result}`).

Rotations reuse the rotator's own `decide()` / `execute_swap()` (same rollback and
safety as automatic swaps); speedtests are a bounded Cloudflare down/up probe (a
few MB) so occasional manual runs don't trigger Proton's per-IP throttling.

## Install

```bash
# 1. Install with the control extra (adds fastapi + uvicorn to the venv)
cd ~/proton-wg-rotator && .venv/bin/pip install -e ".[control]"

# 2. Configure the allowed Tailscale login
printf 'allowed_login = "you@example.com"\n' > state/control.toml
chmod 600 state/control.toml   # or set Environment=PROTONWG_TS_LOGIN= in the unit

# 3. Install the service (loopback bind)
sudo sed "s#REPLACE_WITH_PROJECT_ROOT#$PWD#g" \
  systemd/protonwg-control-api.service | sudo tee /etc/systemd/system/protonwg-control-api.service
sudo systemctl daemon-reload && sudo systemctl enable --now protonwg-control-api

# 4. Publish it over Tailscale (HTTPS, tailnet only)
sudo tailscale serve --bg --https=443 http://127.0.0.1:8788
# -> https://<magicdns-name>/   (open on your phone; Add to Home Screen)
```

## Tailscale must bypass the Proton tunnel

This gateway's default route is `dev wg0` (Proton), so by default Tailscale's own
underlay traffic goes **through** the VPN — pinning Tailscale to the Proton exit
and making it flap on every rotation. `scripts/tsbypass.sh` adds a high-priority
policy-routing rule sending Tailscale's fwmark-`0x80000` packets out the real LAN
gateway instead; normal client traffic still exits via Proton. Install it to run
at boot (and after `tailscaled`):

```bash
sudo sed "s#REPLACE_WITH_PROJECT_ROOT#$PWD#g" \
  systemd/protonwg-tsbypass.service | sudo tee /etc/systemd/system/protonwg-tsbypass.service
sudo systemctl daemon-reload && sudo systemctl enable --now protonwg-tsbypass
```

Verify the split (marked = Tailscale, unmarked = clients):

```bash
sudo ip route get 1.1.1.1 mark 0x80000   # -> via <LAN gateway> dev <lan iface>
ip route get 1.1.1.1                      # -> dev wg0
sudo tailscale netcheck                   # IPv4 shows your real WAN IP, not the Proton exit
```

Edit the gateway/interface at the top of `scripts/tsbypass.sh` (or via
`TSBYPASS_GW` / `TSBYPASS_DEV`) if yours differ.
