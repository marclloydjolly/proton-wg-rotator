"""
Thin wrapper around Proton's API for the three things we need:

    1. Authenticated session (SRP via proton-client).
    2. Listing logical servers (/vpn/v1/logicals).
    3. Registering a WireGuard client certificate (/vpn/v1/certificate).

Session state is persisted as JSON via proton-client's dump/load so the CLI
doesn't re-prompt for credentials on every run.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from proton.api import Session
from proton.exceptions import ProtonError

from ._fsutil import chown_to_parent_owner
from .appversion import (
    VERSION_PROBE_ENDPOINT,
    VERSION_REJECTED_MARKERS,
    candidate_appversions,
)

# The x-pm-appversion we send impersonates an official Proton client so the API
# serves full data (Score/Load + WG cert issuance). Proton retires old client
# identities: it force-deprecated the whole "linux-vpn@" slug in Dec 2026
# (every version rejected), so we use a live slug. When this one is rejected the
# session self-heals across both version and slug (see candidate_appversions);
# the healed value is persisted to state/appversion and preferred thereafter.
API_URL = "https://vpn-api.proton.me"
APP_VERSION = "windows-vpn@5.0.0"
USER_AGENT = "ProtonVPN/5.0.0 (Windows NT 10.0; Win64; x64)"

# Proton API error strings we recognise as "access token expired, try refresh".
# We match on substring because ProtonError exposes the message as str() only.
_AUTH_EXPIRED_MARKERS = (
    "Invalid access token",
    "Access token is invalid",
    "Authentication required",
)


class ProtonAPIError(RuntimeError):
    """Raised when a Proton API call returns a non-success Code."""


class ProtonAuthRefreshFailed(ProtonAPIError):
    """The refresh token is also expired; the user must re-run `protonwg login`."""


@dataclass
class CertificateResponse:
    serial_number: str
    certificate_pem: str
    server_public_key_pem: str
    expiration_time: int  # unix seconds
    refresh_time: int
    mode: str
    device_name: str


class ProtonClient:
    """Authenticated client; instantiate once, reuse for multiple calls."""

    def __init__(self, session_path: Path):
        self.session_path = session_path
        self._session: Session | None = None

    # ---- session lifecycle ------------------------------------------------

    def _new_session(self) -> Session:
        # TLSPinning=False is required: proton-client 0.5.1's
        # TLSPinningHTTPSConnectionPool passes `strict` positionally to
        # urllib3's HTTPSConnectionPool, but urllib3 removed that arg — so the
        # boolean lands in the `timeout` slot and urllib3 rejects it. We lose
        # Proton's public-key pinning but still get standard HTTPS + CA
        # validation, which is fine against a well-known CA-signed endpoint.
        return Session(
            api_url=API_URL,
            appversion=APP_VERSION,
            user_agent=USER_AGENT,
            TLSPinning=False,
        )

    def login(self, username: str, password: str) -> None:
        """Interactive SRP login. Writes the session to disk on success."""
        sess = self._new_session()
        sess.authenticate(username, password)
        self._session = sess
        self._save()

    def logout(self) -> None:
        if self.session_path.exists():
            try:
                sess = self._load_session()
                sess.logout()
            except Exception:
                pass
            self.session_path.unlink(missing_ok=True)
        self._session = None

    def is_logged_in(self) -> bool:
        return self.session_path.exists()

    @property
    def _appversion_file(self) -> Path:
        return self.session_path.parent / "appversion"

    def _read_persisted_appversion(self) -> str | None:
        try:
            v = self._appversion_file.read_text().strip()
            return v or None
        except OSError:
            return None

    def _effective_appversion(self) -> str:
        """The app version to send: the self-healed value if one is persisted,
        else the compiled-in constant.

        A persisted value is always preferred because the healer only writes a
        value the live API actually accepted — empirically known-good beats a
        hardcoded guess, and across-slug it can't be ordered by version anyway
        (a healed "Other" has no version tuple). If a persisted value later goes
        stale, the next call fails and re-heals, overwriting it; the constant is
        only the default for a fresh install with nothing persisted yet."""
        return self._read_persisted_appversion() or APP_VERSION

    def _persist_appversion(self, appversion: str) -> None:
        try:
            self._appversion_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._appversion_file.with_suffix(".tmp")
            tmp.write_text(appversion + "\n")
            os.chmod(tmp, 0o644)
            tmp.replace(self._appversion_file)
            chown_to_parent_owner(self._appversion_file)
        except OSError:
            pass

    def _load_session(self) -> Session:
        with self.session_path.open("r") as fh:
            dump = json.load(fh)
        # Proton enforces a MINIMUM app version and rejects stale ones with
        # "This version of the app is no longer supported". The appversion is
        # baked into the session's request headers at construction from
        # dump["appversion"], so overwrite the stored value with the effective
        # version (self-healed if present, else the constant) on every load.
        dump["appversion"] = self._effective_appversion()
        dump["user_agent"] = USER_AGENT
        # Session.load is a static method that returns a fresh Session object
        # with the dump applied; calling it as an instance method throws the
        # loaded state away and returns nothing.
        return Session.load(dump, TLSPinning=False)

    def _heal_appversion(self, sess: Session) -> bool:
        """Proton rejected our app version. Probe accepted alternatives (higher
        versions of the same slug, then other official client slugs); on the
        first the server accepts, update the live session header, persist it,
        and report success so the caller can retry. Returns False if none
        worked. Used when the access token is still valid (authed probe)."""
        start = self._effective_appversion()
        for cand in candidate_appversions(start):
            sess.s.headers["x-pm-appversion"] = cand
            try:
                sess.api_request(VERSION_PROBE_ENDPOINT)
            except ProtonError:
                continue  # rejected or transient — try the next candidate
            self._persist_appversion(cand)
            return True
        sess.s.headers["x-pm-appversion"] = start  # restore
        return False

    def _refresh_session(self, sess: Session) -> None:
        """Refresh the access token via the long-lived refresh token.

        If Proton rejects the refresh on app-version grounds (it periodically
        retires whole client slugs), heal *through the refresh call itself*:
        ``_heal_appversion`` can't help here because it probes an authed
        endpoint and our access token is already dead, whereas ``refresh()``
        validates the app version before it touches the refresh token, so a
        version-rejected refresh does NOT consume the token and we can safely
        try accepted identities in turn. The first that refreshes wins and is
        persisted. Raises ProtonError if refresh fails for any non-version
        reason (e.g. the refresh token really is expired) or nothing is
        accepted — the caller turns that into a 'run login' message."""
        try:
            sess.refresh()
            return
        except ProtonError as exc:
            if not any(m in str(exc) for m in VERSION_REJECTED_MARKERS):
                raise

        start = self._effective_appversion()
        last_exc: ProtonError | None = None
        for cand in candidate_appversions(start):
            sess.s.headers["x-pm-appversion"] = cand
            try:
                sess.refresh()
            except ProtonError as exc:
                if any(m in str(exc) for m in VERSION_REJECTED_MARKERS):
                    last_exc = exc
                    continue  # this identity also retired — try the next
                raise  # a real refresh failure (dead token, etc.) — give up
            self._persist_appversion(cand)
            return

        sess.s.headers["x-pm-appversion"] = start  # restore
        raise last_exc if last_exc is not None else ProtonError(
            {"Code": 5003, "Error": "No accepted app version found during refresh."}
        )

    def _save(self) -> None:
        if self._session is None:
            return
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.session_path.with_suffix(".tmp")
        with tmp.open("w") as fh:
            json.dump(self._session.dump(), fh, indent=2)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        tmp.replace(self.session_path)
        # If we're root, hand the file back to the owning user so a
        # subsequent user-run (e.g. `protonwg refresh` as marcjolly) can
        # still read the 0600 file.
        chown_to_parent_owner(self.session_path)

    def _ensure_session(self) -> Session:
        if self._session is None:
            if not self.session_path.exists():
                raise ProtonAPIError(
                    "Not logged in. Run `protonwg login` first."
                )
            self._session = self._load_session()
        return self._session

    # ---- API calls --------------------------------------------------------

    def _call(
        self,
        endpoint: str,
        *,
        jsondata: dict[str, Any] | None = None,
        method: str | None = None,
        _retried_after_refresh: bool = False,
        _retried_after_heal: bool = False,
    ) -> dict[str, Any]:
        sess = self._ensure_session()
        try:
            try:
                resp = sess.api_request(endpoint, jsondata=jsondata, method=method)
            except ProtonError as exc:
                msg = str(exc)
                # Proton bumped the minimum app version and rejected ours.
                # Probe for one it accepts, adopt + persist it, and retry.
                if any(m in msg for m in VERSION_REJECTED_MARKERS):
                    if _retried_after_heal or not self._heal_appversion(sess):
                        raise
                    self._save()
                    return self._call(
                        endpoint,
                        jsondata=jsondata,
                        method=method,
                        _retried_after_refresh=_retried_after_refresh,
                        _retried_after_heal=True,
                    )
                # The cached SRP access token has a short lifetime (typically
                # ~24h). When it expires the server returns "Invalid access
                # token" — we should swap it for a fresh one using the
                # long-lived refresh token, persist the new session, and retry
                # the original call. If refresh itself fails (refresh token
                # also expired, account changed, etc.) the user has to
                # re-login.
                is_auth_expired = any(m in msg for m in _AUTH_EXPIRED_MARKERS)
                if not is_auth_expired or _retried_after_refresh:
                    raise
                try:
                    self._refresh_session(sess)
                except ProtonError as refresh_exc:
                    raise ProtonAuthRefreshFailed(
                        "Cached session expired and refresh failed "
                        f"({refresh_exc}). Run `protonwg login` to "
                        "re-authenticate."
                    ) from refresh_exc
                # Persist the rotated tokens before retrying so a crash
                # mid-retry doesn't leave the stale token on disk.
                self._save()
                return self._call(
                    endpoint,
                    jsondata=jsondata,
                    method=method,
                    _retried_after_refresh=True,
                )
        finally:
            # proton-client rotates refresh tokens; re-persist after every
            # successful call. (No-op if `refresh()` already saved.)
            self._save()
        if not isinstance(resp, dict):
            raise ProtonAPIError(f"Unexpected response type: {type(resp)}")
        code = resp.get("Code")
        if code not in (1000, 1001):
            raise ProtonAPIError(
                f"Proton API error on {endpoint}: Code={code} "
                f"Error={resp.get('Error', '<no error field>')}"
            )
        return resp

    def get_logicals(self) -> list[dict[str, Any]]:
        """Full list of logical servers with metadata."""
        resp = self._call("/vpn/v1/logicals")
        return resp.get("LogicalServers", [])

    def register_certificate(
        self,
        ed25519_public_pem: str,
        *,
        device_name: str,
        duration: str = "525600 min",  # 365 days, Proton's stated maximum
        features: dict[str, Any] | None = None,
    ) -> CertificateResponse:
        """
        Issue (or rotate) a WireGuard cert tied to this client public key.
        The same cert authorises the client for every server on the account's
        tier — per-server targeting happens at connect time.
        """
        body = {
            "ClientPublicKey": ed25519_public_pem,
            "ClientPublicKeyMode": "EC",
            "Mode": "persistent",
            "DeviceName": device_name,
            "Duration": duration,
            "Features": features
            or {
                "NetShieldLevel": 0,
                "RandomNAT": False,
                "PortForwarding": False,
                "SplitTCP": True,
            },
        }
        resp = self._call("/vpn/v1/certificate", jsondata=body, method="POST")
        return CertificateResponse(
            serial_number=resp["SerialNumber"],
            certificate_pem=resp["Certificate"],
            server_public_key_pem=resp["ServerPublicKey"],
            expiration_time=int(resp["ExpirationTime"]),
            refresh_time=int(resp["RefreshTime"]),
            mode=resp["Mode"],
            device_name=resp["DeviceName"],
        )
