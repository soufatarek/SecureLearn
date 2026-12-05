"""One simulated browser (WP6): a requests.Session with CSRF bootstrap, Origin, bearer token and login pacing."""

from __future__ import annotations

import collections
import hashlib
import hmac
import base64
import os
import threading
import time
from dataclasses import dataclass, field

import pyotp
import requests
import urllib3

from .evidence import Evidence

USER_AGENT = "SecureLearn-DAST/1.0"
API = "/api/v1/"
MAX_LOGINS_PER_MINUTE = 8  # nginx auth zone is 10 per minute (burst 5)
TOTP_STEP = 30

AUTH_RATE_PER_MINUTE = float(os.environ.get("SL_AUTH_RATE_PER_MIN", "8"))  # every /auth/ call except refresh shares nginx zone "auth"
_last_auth_call = [0.0]
_login_times: collections.deque = collections.deque()
_pace_lock = threading.Lock()
_used_totp_steps: set[tuple[str, int]] = set()


@dataclass(frozen=True)
class Config:
    base_url: str
    origin: str
    host_header: str | None
    verify_tls: bool
    password: str = field(repr=False)
    totp_seed: str = field(repr=False)
    domain: str = "demo.securelearn.invalid"

    @classmethod
    def from_env(cls) -> "Config":
        base = os.environ.get("SL_BASE_URL", "https://localhost:8443").rstrip("/")
        verify = os.environ.get("SL_VERIFY_TLS", "false").strip().lower()
        verify_tls = verify not in ("false", "0", "no")
        local = base.startswith(("https://localhost", "https://127.0.0.1", "https://nginx"))
        if not verify_tls and not local:
            raise RuntimeError("SL_VERIFY_TLS=false is only allowed for a local target; use true for any other host")
        return cls(base_url=base, origin=os.environ.get("SL_ORIGIN", base).rstrip("/"),
                   host_header=os.environ.get("SL_HOST_HEADER") or None, verify_tls=verify_tls,
                   password=os.environ.get("SL_PASSWORD", ""), totp_seed=os.environ.get("SL_TOTP_SEED", ""))

    def email(self, key: str) -> str:
        return f"{key}@{self.domain}"


def totp_secret(seed: str, email: str) -> str:
    """Same derivation as seed_demo (5a): base32 of the first 160 bits of HMAC-SHA256(seed, email)."""
    digest = hmac.new(seed.encode(), email.encode(), hashlib.sha256).digest()[:20]
    return base64.b32encode(digest).decode()


def next_totp(secret: str, now: float | None = None) -> str:
    """A code whose time step this process has not used for the secret (the server accepts each step once)."""
    while True:
        now = time.time() if now is None else now
        totp = pyotp.TOTP(secret, interval=TOTP_STEP)
        base = int(now // TOTP_STEP)
        for offset in (0, -1, 1):
            step = base + offset
            if (secret, step) not in _used_totp_steps:
                _used_totp_steps.add((secret, step))
                return totp.at(step * TOTP_STEP)
        time.sleep(TOTP_STEP - (now % TOTP_STEP) + 1)
        now = None


def _pace_auth_call() -> None:
    """Space calls under /api/v1/auth/ (nginx zone "auth": 10 r/min, burst 5 in production; 600 r/min in the load-test
    overlay). Set SL_AUTH_RATE_PER_MIN for a relaxed target; the default fits the production zone."""
    with _pace_lock:
        wait = _last_auth_call[0] + 60.0 / AUTH_RATE_PER_MINUTE - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_auth_call[0] = time.monotonic()


def quiet_period() -> None:
    """Wait until this process has sent no login for a minute, so a burst starts with a clean DRF "auth" window."""
    with _pace_lock:
        while _login_times:
            wait = 60 - (time.monotonic() - _login_times[-1]) + 0.5
            if wait <= 0:
                _login_times.clear()
                return
            time.sleep(wait)


def _pace() -> None:
    with _pace_lock:
        while True:
            now = time.monotonic()
            while _login_times and now - _login_times[0] > 60:
                _login_times.popleft()
            if len(_login_times) < MAX_LOGINS_PER_MINUTE:
                _login_times.append(now)
                return
            time.sleep(60 - (now - _login_times[0]) + 0.5)


class Client:
    def __init__(self, cfg: Config, evidence: Evidence, label: str, user_agent: str = USER_AGENT):
        self.cfg, self.ev, self.label = cfg, evidence, label
        self.test = "setup"
        self.session = requests.Session()
        self.session.verify = cfg.verify_tls
        self.user_agent = user_agent
        self.access_token: str | None = None
        self.csrf_token: str | None = None
        self.user_id: str | None = None
        if not cfg.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # ------------------------------------------------------------------ plumbing
    def url(self, path: str) -> str:
        return self.cfg.base_url + (path if path.startswith("/") else API + path)

    def cookie(self, name: str) -> str | None:
        return next((c.value for c in self.session.cookies if c.name == name), None)

    def cookie_domain(self) -> str:
        for c in self.session.cookies:
            return c.domain
        raise RuntimeError("no cookie yet: bootstrap CSRF first")

    def set_cookie(self, name: str, value: str) -> None:
        """Replace (or plant) a cookie for the target host, as the browser would send it."""
        domain = self.cookie_domain()
        for c in list(self.session.cookies):
            if c.name == name:
                self.session.cookies.clear(c.domain, c.path, c.name)
        self.session.cookies.set(name, value, domain=domain, path="/", secure=True)
        self.ev.register(value)

    def clone(self, label: str, user_agent: str | None = None) -> "Client":
        other = Client(self.cfg, self.ev, label, user_agent or self.user_agent)
        other.session.cookies.update(self.session.cookies)
        other.access_token, other.csrf_token, other.user_id = self.access_token, self.csrf_token, self.user_id
        other.test = self.test
        return other

    def request(self, method: str, path: str, *, json=None, data=None, files=None, headers=None, bearer="auto",
                csrf="auto", origin="auto", allow_redirects=False, timeout=60) -> requests.Response:
        """Send one request. bearer: "auto" (own token), None (none) or an explicit token string.
        csrf: "auto" (fetch/keep a token for unsafe methods), None (omit) or an explicit token.
        origin: "auto" (the configured origin on unsafe methods), None (omit) or an explicit value."""
        unsafe = method.upper() not in ("GET", "HEAD", "OPTIONS")
        hdrs = {"User-Agent": self.user_agent, "Accept": "application/json"}
        if self.cfg.host_header:
            hdrs["Host"] = self.cfg.host_header
        token = self.access_token if bearer == "auto" else bearer
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if unsafe:
            if csrf == "auto":
                csrf = self.csrf_token or self.fetch_csrf()
            if csrf:
                hdrs["X-CSRFToken"] = csrf
            if origin == "auto":
                origin = self.cfg.origin
            if origin:
                hdrs["Origin"] = origin
        hdrs.update(headers or {})
        if path.lstrip("/").startswith(("auth/", "api/v1/auth/")) and "auth/refresh/" not in path:
            _pace_auth_call()
        self.ev.register(token if isinstance(token, str) else None, csrf if isinstance(csrf, str) else None)
        resp = self.session.request(method, self.url(path), json=json, data=data, files=files, headers=hdrs,
                                    allow_redirects=allow_redirects, timeout=timeout)
        self._record(resp, json if json is not None else data)
        self.ev.register(*(c.value for c in self.session.cookies))
        return resp

    def _record(self, resp: requests.Response, body) -> None:
        req = resp.request
        try:
            text = resp.text
        except Exception:  # pragma: no cover
            text = ""
        raw_headers = resp.raw.headers
        set_cookies = raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []
        resp_headers = dict(resp.headers)
        if set_cookies:
            resp_headers["Set-Cookie"] = " | ".join(set_cookies)
        self.ev.record(test=self.test, label=self.label,
                       request={"method": req.method, "url": req.url, "headers": dict(req.headers),
                                "body": body if isinstance(body, (dict, list)) else (
                                    "<binary or form body>" if body else "")},
                       response={"status": resp.status_code, "headers": resp_headers, "body": text[:4000]})

    @staticmethod
    def set_cookie_headers(resp: requests.Response) -> list[str]:
        raw = resp.raw.headers
        return raw.getlist("Set-Cookie") if hasattr(raw, "getlist") else []

    # ------------------------------------------------------------------ CSRF and login
    def fetch_csrf(self) -> str:
        resp = self.request("GET", "csrf/", bearer=None)
        resp.raise_for_status()
        self.csrf_token = resp.json()["csrfToken"]
        self.ev.register(self.csrf_token)
        return self.csrf_token

    def login(self, key_or_email: str, totp: bool | None = None) -> "Client":
        """Sign in as a seeded account (key like ``student``) or an e-mail. TOTP is used when the server asks."""
        email = key_or_email if "@" in key_or_email else self.cfg.email(key_or_email)
        self.ev.register(self.cfg.password)
        self.fetch_csrf()
        _pace()
        resp = self.request("POST", "auth/login/", json={"email": email, "password": self.cfg.password})
        if resp.status_code != 200:
            raise AssertionError(f"login failed for {email}: {resp.status_code} {resp.text[:200]}")
        body = resp.json()
        self.csrf_token = None  # Django rotates the CSRF secret at login
        if body.get("mfa_required"):
            self.password_stage_session = self.cookie("__Host-sl_session")
            if "totp" not in body.get("methods", []):
                raise AssertionError("no TOTP factor offered")
            secret = totp_secret(self.cfg.totp_seed, email)
            _pace()
            code = next_totp(secret)  # after pacing: the code must be fresh when it is sent
            self.ev.register(code)
            resp = self.request("POST", "auth/login/mfa/totp/", json={"code": code})
            if resp.status_code != 200:
                raise AssertionError(f"TOTP step failed for {email}: {resp.status_code} {resp.text[:200]}")
            body = resp.json()
            self.csrf_token = None
        self.access_token = body["access_token"]
        self.ev.register(self.access_token)
        me = self.request("GET", "auth/me/")
        me.raise_for_status()
        self.user_id = me.json()["id"]
        return self

    # ------------------------------------------------------------------ helpers
    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def patch(self, path, **kw):
        return self.request("PATCH", path, **kw)
