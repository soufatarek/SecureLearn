"""Sign in as instructor_cs (password + TOTP) and write the credentials ZAP replays (WP6).

Runs in a python:3.12-slim container on the same Docker network as nginx, so the session's device binding (User-Agent
family and the /24 of the client address) matches what ZAP sends later. Writes ``$ZAP_OUT/auth.env`` (mode 600, never
committed, deleted by run_dast.sh) with ZAP_AUTH_HEADER, ZAP_COOKIE and ZAP_CSRF. Prints nothing secret.

Environment: SL_BASE_URL (default https://nginx:8443), SL_ORIGIN (https://localhost:8443), SL_HOST_HEADER
(localhost:8443), SL_PASSWORD, SL_TOTP_SEED, ZAP_OUT (default /out).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import pathlib
import sys
import time

import pyotp
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
BASE = os.environ.get("SL_BASE_URL", "https://nginx:8443").rstrip("/")
ORIGIN = os.environ.get("SL_ORIGIN", "https://localhost:8443")
HOST = os.environ.get("SL_HOST_HEADER", "localhost:8443")
EMAIL = "instructor_cs@demo.securelearn.invalid"
UA = "SecureLearn-DAST/1.0"
HEADERS = {"User-Agent": UA, "Host": HOST, "Origin": ORIGIN, "Accept": "application/json"}


def totp_code(seed: str, email: str, offset: int) -> str:
    secret = base64.b32encode(hmac.new(seed.encode(), email.encode(), hashlib.sha256).digest()[:20]).decode()
    return pyotp.TOTP(secret).at(int(time.time() // 30 + offset) * 30)


def attempt(password: str, seed: str, offset: int) -> dict:
    session = requests.Session()
    session.verify = False
    csrf = session.get(f"{BASE}/api/v1/csrf/", headers=HEADERS, timeout=30).json()["csrfToken"]
    login = session.post(f"{BASE}/api/v1/auth/login/", json={"email": EMAIL, "password": password},
                         headers={**HEADERS, "X-CSRFToken": csrf}, timeout=60)
    login.raise_for_status()
    body = login.json()
    if body.get("mfa_required"):
        csrf = session.get(f"{BASE}/api/v1/csrf/", headers=HEADERS, timeout=30).json()["csrfToken"]
        mfa = session.post(f"{BASE}/api/v1/auth/login/mfa/totp/", json={"code": totp_code(seed, EMAIL, offset)},
                           headers={**HEADERS, "X-CSRFToken": csrf}, timeout=60)
        mfa.raise_for_status()
        body = mfa.json()
    csrf = session.get(f"{BASE}/api/v1/csrf/", headers=HEADERS, timeout=30).json()["csrfToken"]
    cookies = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
    me = session.get(f"{BASE}/api/v1/auth/me/", headers={**HEADERS, "Authorization": f"Bearer {body['access_token']}"},
                     timeout=30)
    me.raise_for_status()
    return {"ZAP_AUTH_HEADER": f"Bearer {body['access_token']}", "ZAP_COOKIE": cookies, "ZAP_CSRF": csrf,
            "expires_in": body.get("expires_in")}


def main() -> int:
    password, seed = os.environ["SL_PASSWORD"], os.environ["SL_TOTP_SEED"]
    last = None
    for offset in (1, 0, -1):  # +1 first: the pytest run used the current and previous steps
        try:
            result = attempt(password, seed, offset)
            break
        except requests.RequestException as exc:
            last = exc
            time.sleep(8)
    else:
        print(f"get_auth: sign-in failed ({type(last).__name__})", file=sys.stderr)
        return 1
    out = pathlib.Path(os.environ.get("ZAP_OUT", "/out"))
    out.mkdir(parents=True, exist_ok=True)
    target = out / "auth.env"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        for key in ("ZAP_AUTH_HEADER", "ZAP_COOKIE", "ZAP_CSRF"):
            fh.write(f"{key}={result[key]}\n")
    template = pathlib.Path(__file__).with_name("af-plan.yaml").read_text(encoding="utf-8")
    for key in ("ZAP_AUTH_HEADER", "ZAP_COOKIE", "ZAP_CSRF"):
        if any(ch in result[key] for ch in '"\
'):
            raise SystemExit(f"get_auth: {key} contains a character that cannot be put into the YAML plan")
        template = template.replace("${" + key + "}", result[key])
    plan = out / "af-plan.yaml"
    fd = os.open(plan, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)  # the ZAP container runs as another uid
    with os.fdopen(fd, "w") as fh:
        fh.write(template)
    print(f"get_auth: wrote {target} and {plan} (access token lifetime {result['expires_in']} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
