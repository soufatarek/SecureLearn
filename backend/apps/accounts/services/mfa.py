"""TOTP (pyotp) and WebAuthn (py_webauthn) against the mfa_factors table.

No custom cryptography: both libraries do the verification. Secrets live in the encrypted
``secret`` column; the setup secret is held in the server-side session until confirmed.
"""

from __future__ import annotations

import datetime
import hmac
import json
import logging
import re
import time

import pyotp
from django.conf import settings
from django.core.cache import cache
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, UserVerificationRequirement

from apps.accounts.models import MfaFactor, MfaType, User

logger = logging.getLogger("securelearn.security")

TOTP_PENDING_KEY = "_sl_totp_pending"
WEBAUTHN_REG_KEY = "_sl_wa_reg_challenge"
CODE_RE = re.compile(r"^\d{6}$")
TOTP_STEP_SECONDS = 30
TOTP_REPLAY_TTL = 4 * TOTP_STEP_SECONDS  # outlives the +-1 step acceptance window
MAX_WEBAUTHN_FACTORS = 10


class MfaError(Exception):
    """A second-factor check failed (message is internal; the API answers generically)."""


# --------------------------------------------------------------------------- TOTP
def new_totp_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(user: User, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="SecureLearn LMS")


def check_totp(factor_key: str, secret: str, code: str, *, now: float | None = None) -> bool:
    """Accepts the previous, current and next time-step; each step can be used once per factor."""
    if not isinstance(code, str) or not CODE_RE.match(code):
        return False
    now = time.time() if now is None else now
    totp = pyotp.TOTP(secret, interval=TOTP_STEP_SECONDS)
    base_step = totp.timecode(datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc))
    matched = None
    for offset in (-1, 0, 1):
        expected = totp.generate_otp(base_step + offset)
        if hmac.compare_digest(expected, code):
            matched = base_step + offset
    if matched is None:
        return False
    if not cache.add(f"totp_used:{factor_key}:{matched}", 1, TOTP_REPLAY_TTL):
        logger.warning("totp replay rejected", extra={"event": "mfa.totp_replay"})
        return False
    return True


def verify_user_totp(user: User, code: str) -> MfaFactor | None:
    for factor in user.mfa_factors.filter(type=MfaType.TOTP):
        if check_totp(str(factor.pk), factor.secret, code):
            return factor
    return None


# --------------------------------------------------------------------------- WebAuthn
def _origin() -> str:
    return settings.FRONTEND_ORIGIN.rstrip("/")


def _credential_id(credential) -> str:
    cid = credential.get("id") if isinstance(credential, dict) else None
    if not isinstance(cid, str) or not cid or len(cid) > 1024:
        raise MfaError("missing credential id")
    return cid


def authentication_options(user: User) -> tuple[dict, bytes]:
    allowed = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(f.credential_id))
        for f in user.mfa_factors.filter(type=MfaType.WEBAUTHN)
    ]
    if not allowed:
        raise MfaError("no webauthn factor")
    options = generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID, allow_credentials=allowed,
        user_verification=UserVerificationRequirement.PREFERRED)
    return json.loads(options_to_json(options)), options.challenge


def verify_authentication(user: User, credential, challenge: bytes) -> MfaFactor:
    factor = user.mfa_factors.filter(type=MfaType.WEBAUTHN, credential_id=_credential_id(credential)).first()
    if factor is None:
        raise MfaError("unknown credential for this user")
    stored = json.loads(factor.secret)
    try:
        verified = verify_authentication_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=_origin(), credential_public_key=base64url_to_bytes(stored["public_key"]),
            credential_current_sign_count=int(stored.get("sign_count", 0)))
    except Exception as exc:  # noqa: BLE001 - library raises many types; all mean "reject"
        raise MfaError(type(exc).__name__) from None
    current, new = int(stored.get("sign_count", 0)), int(verified.new_sign_count)
    if (current or new) and new <= current:  # cloned authenticator: counter must increase
        logger.warning("webauthn sign counter regression", extra={"event": "mfa.webauthn_clone_suspected"})
        raise MfaError("sign counter regression")
    stored["sign_count"] = new
    factor.secret = json.dumps(stored, separators=(",", ":"))
    factor.save(update_fields=["secret", "updated_at"])
    return factor


def registration_options(user: User) -> tuple[dict, bytes]:
    existing = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(f.credential_id))
        for f in user.mfa_factors.filter(type=MfaType.WEBAUTHN)
    ]
    options = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID, rp_name=settings.WEBAUTHN_RP_NAME, user_name=user.email,
        user_id=user.pk.bytes, user_display_name=user.full_name or user.email, exclude_credentials=existing,
        authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.PREFERRED))
    return json.loads(options_to_json(options)), options.challenge


def verify_registration(user: User, credential, challenge: bytes) -> MfaFactor:
    try:
        verified = verify_registration_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=_origin())
    except Exception as exc:  # noqa: BLE001
        raise MfaError(type(exc).__name__) from None
    credential_id = bytes_to_base64url(verified.credential_id)
    if MfaFactor.objects.filter(credential_id=credential_id).exists():
        raise MfaError("credential already registered")
    transports = []
    response = credential.get("response") if isinstance(credential, dict) else None
    if isinstance(response, dict) and isinstance(response.get("transports"), list):
        transports = [t for t in response["transports"] if isinstance(t, str)][:8]
    secret = json.dumps({"public_key": bytes_to_base64url(verified.credential_public_key),
                         "sign_count": int(verified.sign_count), "transports": transports}, separators=(",", ":"))
    return MfaFactor.objects.create(user=user, type=MfaType.WEBAUTHN, secret=secret, credential_id=credential_id)
