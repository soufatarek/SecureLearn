"""Authentication API (/api/v1/auth/). See docs/SPEC.md 8.1.

Access classes (reviewed exceptions to the deny-by-default RBAC rule, R-PERM):
* PUBLIC (AllowAny): login, MFA login steps, password reset, refresh. CSRF is still enforced by
  SessionBoundJWTAuthentication; all but refresh are throttled (scope "auth"), refresh has its own
  throttle and attempt limiter.
* Tokens (D32): a successful login issues the access JWT in the body and the rotating refresh token
  in an HttpOnly cookie; POST refresh/ rotates it. Every API call needs the bearer AND the session.
* SELF (IsActiveUser): everything else; always acts on request.user, never on a client id
  (session/factor ids are looked up inside the user's own rows, so others' ids yield 404).
* Enrolment-only session (MFA_REQUIRED_FOR_STAFF, SPEC 8.1): a staff account without a factor
  gets 403 ``mfa_required`` from IsActiveUser everywhere except the views marked
  ``mfa_enrolment_allowed = True`` below, which are exactly what /account/security needs.
* Binding a factor (D26): the password alone never binds one. A session that has not passed a
  second factor (any account, students included) must also present the single-use code e-mailed by
  mfa/enrolment-code/. The requirement is a flag on the server-side session, not account state.

Failure paths that update lockout counters RETURN their response instead of raising:
ATOMIC_REQUESTS would roll the counters back if an exception escaped the view.
"""

from __future__ import annotations

import logging

from django.conf import settings
from django.contrib.auth import get_user
from django.contrib.auth import logout as django_logout
from django.contrib.auth import update_session_auth_hash
from django.db import transaction
from django.db.models import Max
from django.utils import timezone
from rest_framework import status
from rest_framework.exceptions import AuthenticationFailed, NotFound, ValidationError
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from apps.accounts.models import MfaFactor, MfaType, RefreshToken, RevokeReason, User, UserProfile, UserSession, UserStatus
from apps.accounts.serializers import (
    LoginSerializer,
    MfaFactorSerializer,
    PasswordChangeSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetRequestSerializer,
    ProfileUpdateSerializer,
    ReauthSerializer,
    RecoveryCodeSerializer,
    SessionSerializer,
    TotpCodeSerializer,
    TotpConfirmSerializer,
    WebAuthnCredentialSerializer,
    WebAuthnRegisterSerializer,
    mask_national_id,
)
from apps.accounts.services import attempts
from apps.accounts.services import auth as auth_service
from apps.accounts.services import mfa as mfa_service
from apps.accounts.services import enrolment, notifications, passwords, recovery
from apps.accounts.services.sessions import (
    SESSION_ROW_KEY,
    clear_refresh_cookie,
    current_session_id,
    deny_after_commit,
    end_session,
    handle_drift,
    hash_refresh_token,
    issue_tokens,
    revoke_sessions,
    revoke_user_sessions,
    session_state,
    set_refresh_cookie,
    token_payload,
)
from apps.accounts.throttles import auth_throttle_classes, refresh_throttle_classes
from apps.audit.services import Outcome, record
from apps.core.authentication import CsrfOnlySessionAuthentication, CsrfSessionAuthentication
from apps.core.net import network_prefix
from apps.core.exceptions import Conflict, error_body
from apps.rbac.permissions import IsActiveUser
from apps.rbac.services import describe_access

limiter_logger = logging.getLogger("securelearn.security")

GENERIC_LOGIN_ERROR = "Invalid email or password."


def _error(request, code: str, message: str, http_status: int = 400, fields=None) -> Response:
    return Response(error_body(code, message, getattr(request, "request_id", None), fields), status=http_status)


def _locked_response(request) -> Response:
    return _error(request, "locked", "Too many attempts. Try again later.", http_status=429)


def _reauth_failure(request, user: User, password: str, action: str, object_type: str, object_id,
                    field: str = "password") -> Response | None:
    """Step-up check for a session holder: None when the password is right, else the response to
    RETURN (lockout counters must not be rolled back by raising).

    The user's own row is locked and its lockout fields reloaded first: request.user was loaded
    before any parallel step-up attempt failed, so without this N parallel guesses would all pass
    is_locked() and get past the threshold.

    The session row is re-read once the lock is held: a request that queued on the lock behind an
    MFA change (which revokes the user's other sessions) must not act on a session that has just
    been revoked (D26 race)."""
    auth_service.lock_and_refresh_lockout(user)
    sid = current_session_id(request)
    if not sid or not UserSession.objects.filter(id=sid, user=user, revoked_at__isnull=True,
                                                 expires_at__gt=timezone.now()).exists():
        record(action, request=request, outcome=Outcome.DENIED, object_type=object_type, object_id=object_id)
        return _error(request, "not_authenticated", "Your session has ended. Sign in again.", http_status=401)
    if auth_service.is_locked(user):
        return _locked_response(request)
    if user.check_password(password):
        return None
    auth_service.register_failure(user, user.email)
    record(action, request=request, outcome=Outcome.DENIED, object_type=object_type, object_id=object_id)
    return _error(request, "validation_error", "Invalid input.", fields={field: ["Incorrect password."]})


def _ip_prefix(request) -> str | None:
    """Network the limiter keys the client on (IPv4 as-is, IPv6 to its /64), or None with an error log."""
    prefix = network_prefix(getattr(request, "client_ip", None))
    if prefix is None:
        limiter_logger.error("client IP unavailable: IP-based attempt limiter keys skipped")
    return prefix


def _scoped_keys(request, scope: str, email: str | None, account_limit: int, ip_limit: int) -> list[attempts.AttemptKey]:
    """Account key + IP/account pair (both with backoff) + IP-only (threshold-only, higher limit).
    Known and unknown e-mails key identically (D30)."""
    prefix = _ip_prefix(request)
    keys = []
    if email is not None:
        keys.append(attempts.AttemptKey(scope, "account", email, account_limit))
        if prefix is not None:
            keys.append(attempts.AttemptKey(scope, "ip_account", f"{prefix}|{email}", account_limit))
    if prefix is not None:
        keys.append(attempts.AttemptKey(scope, "ip", prefix, ip_limit, backoff=False))
    return keys


def _login_keys(request, email: str) -> list[attempts.AttemptKey]:
    return _scoped_keys(request, "login", email, settings.LOGIN_LOCKOUT_THRESHOLD, settings.LOGIN_IP_FAILURE_THRESHOLD)


def _blocked_response(request, wait: int | None) -> Response | None:
    """429 + Retry-After when the limiter says wait, else None. RETURNED, never raised (ATOMIC_REQUESTS)."""
    if wait is None:
        return None
    record("auth.backoff", request=request, outcome=Outcome.DENIED)
    response = _error(request, "rate_limited", "Too many attempts. Try again later.", http_status=429)
    response["Retry-After"] = str(wait)
    return response


def _reserve(request, keys) -> Response | None:
    """Atomically count this attempt; a refusal is the 429 to return (the count is then undone)."""
    return _blocked_response(request, attempts.reserve(keys))


def _check(request, keys) -> Response | None:
    """Read-only check for steps that are not themselves guesses."""
    return _blocked_response(request, attempts.retry_after(keys))


def _settle_success(keys) -> None:
    """Success: clear the account and pair keys; the IP-only key is never cleared (an attacker holding
    one valid account must not wipe their IP counter), the success just does not count against it."""
    attempts.reset([k for k in keys if k.kind != "ip"])
    attempts.release([k for k in keys if k.kind == "ip"])


def _login_response(row: UserSession, body: dict) -> Response:
    """Success body plus the access token; the refresh token goes into its cookie only (D32)."""
    issued, refresh_raw = issue_tokens(row, generation=0)
    response = Response({**body, **token_payload(issued)})
    set_refresh_cookie(response, refresh_raw)
    return response


class _EnrolmentCodeRace(Exception):
    """The enrolment code was consumed by a parallel request after it was checked."""


def _enrolment_code_denied(request, user: User, action: str) -> Response:
    record(action, request=request, outcome=Outcome.DENIED, object_type="user", object_id=user.pk)
    return _error(request, "validation_error", "Invalid input.",
                  fields={"enrolment_code": ["Enter the current enrolment code from your e-mail."]})


def _consume_enrolment_code(request, user: User, code: str) -> None:
    """Inside the atomic block that creates the factor: raising rolls the factor back."""
    if not enrolment.consume_code(user, code):
        raise _EnrolmentCodeRace()
    record("mfa.enrolment_code.consumed", request=request, object_type="user", object_id=user.pk)


class PublicAuthView(APIView):
    permission_classes = [AllowAny]  # PUBLIC by design: pre-authentication endpoint
    throttle_classes = auth_throttle_classes()
    throttle_scope = "auth"


class SelfView(APIView):
    permission_classes = [IsActiveUser]  # SELF: acts on request.user only


class SelfAuthView(SelfView):
    throttle_classes = auth_throttle_classes()
    throttle_scope = "auth"


# --------------------------------------------------------------------------- login
def _invalid_login(request, email: str, user: User | None) -> Response:
    locked = bool(user and auth_service.is_locked(user))
    was_locked = locked
    auth_service.register_failure(None if locked else user, email)
    if user is not None and not was_locked and auth_service.is_locked(user):
        record("auth.lockout", request=request, actor=user, object_type="user", object_id=user.pk,
               outcome=Outcome.DENIED)
    record("auth.login", request=request, actor=user if user else None, outcome=Outcome.DENIED)
    fields = {"captcha_required": True} if auth_service.captcha_required(email) else None
    return _error(request, "invalid_credentials", GENERIC_LOGIN_ERROR, fields=fields)


class LoginView(PublicAuthView):
    def post(self, request):
        data = LoginSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        email = User.objects.normalize_email(data.validated_data["email"])
        password = data.validated_data["password"]
        ip = getattr(request, "client_ip", None)

        keys = _login_keys(request, email)
        blocked = _reserve(request, keys)  # counts this attempt as a failure until it succeeds
        if blocked is not None:
            return blocked

        if auth_service.captcha_required(email) and not auth_service.check_captcha(
                data.validated_data.get("turnstile_token"), ip):
            attempts.release(keys)  # no credential was tried, so this is not a guess
            record("auth.login", request=request, outcome=Outcome.DENIED)
            return _error(request, "captcha_required", "Please complete the CAPTCHA and try again.",
                          fields={"captcha_required": True})

        # Exact match on the normalised address, the same string the CAPTCHA counter is keyed on.
        # iexact (SQL UPPER) would also fold look-alikes such as U+017F onto a real account.
        # No select_for_update here on purpose: a row lock held across Argon2 makes concurrent
        # logins for an existing e-mail queue up (timing oracle, SPEC 8.1) and lets one address
        # tie up every worker. check_credentials re-reads the lock after hashing instead.
        user = User.objects.filter(email=email).first()
        if not auth_service.check_credentials(user, password):
            return _invalid_login(request, email, user)

        methods = sorted({f.type.lower() for f in user.mfa_factors.all()})
        if methods:
            if recovery.remaining(user) > 0:
                methods.append("recovery")
            attempts.release(keys)  # password stage passed; the second factor is what is counted next
            auth_service.begin_preauth(request, user)
            record("auth.login.password", request=request, actor=user, object_type="user", object_id=user.pk)
            return Response({"mfa_required": True, "methods": methods})

        row = auth_service.finish_login(request, user)
        _settle_success(keys)
        record("auth.login", request=request, actor=user, object_type="user", object_id=user.pk)
        enrol = bool(settings.MFA_REQUIRED_FOR_STAFF and auth_service.is_staff_user(user))
        return _login_response(row, {"mfa_required": False, "mfa_enrolment_required": enrol})


class _MfaLoginView(PublicAuthView):
    """Shared helpers for the second step. Requires a live pre-auth state in the session."""

    def preauth_user(self, request) -> User:
        user = auth_service.get_preauth_user(request)
        if user is None:
            raise AuthenticationFailed("Sign in again.")
        return user

    def begin(self, request, user: User):
        """(keys, 429 response or None). The attempt is counted before the code is looked at."""
        keys = _login_keys(request, user.email)
        return keys, _reserve(request, keys)

    def failed(self, request, user: User, action: str = "auth.mfa") -> Response:
        auth_service.register_failure(user, user.email)
        dropped = auth_service.note_preauth_failure(request)
        if auth_service.is_locked(user):
            auth_service.drop_preauth(request)
            dropped = True
            record("auth.lockout", request=request, actor=user, object_type="user", object_id=user.pk,
                   outcome=Outcome.DENIED)
        record(action, request=request, actor=user, object_type="user", object_id=user.pk,
               outcome=Outcome.DENIED)
        return _error(request, "invalid_credentials", "Invalid or expired code.",
                      fields={"restart_login": dropped})

    def succeeded(self, request, user: User, keys, action: str = "auth.mfa") -> Response:
        row = auth_service.finish_login(request, user)
        _settle_success(keys)
        enrolment.mark_session_verified(request)  # this session passed a second factor (D26)
        record(action, request=request, actor=user, object_type="user", object_id=user.pk)
        record("auth.login", request=request, actor=user, object_type="user", object_id=user.pk)
        return _login_response(row, {"mfa_required": False})


class LoginTotpView(_MfaLoginView):
    def post(self, request):
        user = self.preauth_user(request)
        keys, blocked = self.begin(request, user)
        if blocked is not None:
            return blocked
        data = TotpCodeSerializer(data=request.data)
        try:
            data.is_valid(raise_exception=True)
        except ValidationError:
            attempts.release(keys)  # a malformed body is not a guess
            raise
        if mfa_service.verify_user_totp(user, data.validated_data["code"]) is None:
            return self.failed(request, user)
        return self.succeeded(request, user, keys)


class LoginRecoveryView(_MfaLoginView):
    """Second step with a single-use recovery code (D37). Counts as a second factor (marks the session
    MFA-verified, D26). A malformed code is a failure like any wrong one."""

    def post(self, request):
        user = self.preauth_user(request)
        keys, blocked = self.begin(request, user)
        if blocked is not None:
            return blocked
        data = RecoveryCodeSerializer(data=request.data)
        try:
            data.is_valid(raise_exception=True)
        except ValidationError:
            attempts.release(keys)  # a malformed body is not a guess
            raise
        if not recovery.consume(user, data.validated_data["code"]):  # normalise() -> None is a failure too
            return self.failed(request, user, "auth.mfa.recovery")
        response = self.succeeded(request, user, keys, "auth.mfa.recovery")
        notifications.enqueue_security_email(user.pk, "recovery_code_used")
        return response


class LoginWebAuthnOptionsView(_MfaLoginView):
    def post(self, request):
        user = self.preauth_user(request)
        blocked = _check(request, _login_keys(request, user.email))  # not a guess: no reservation
        if blocked is not None:
            return blocked
        try:
            options, challenge = mfa_service.authentication_options(user)
        except mfa_service.MfaError:
            raise ValidationError({"non_field_errors": ["Passkeys are not set up for this account."]}) from None
        request.session[auth_service.WEBAUTHN_CHALLENGE_KEY] = bytes_to_base64url(challenge)
        return Response({"options": options})


class LoginWebAuthnVerifyView(_MfaLoginView):
    def post(self, request):
        user = self.preauth_user(request)
        keys, blocked = self.begin(request, user)
        if blocked is not None:
            return blocked
        data = WebAuthnCredentialSerializer(data=request.data)
        try:
            data.is_valid(raise_exception=True)
            raw = request.session.pop(auth_service.WEBAUTHN_CHALLENGE_KEY, None)  # one attempt per challenge
            if not raw:
                raise ValidationError({"non_field_errors": ["Request passkey options first."]})
        except ValidationError:
            attempts.release(keys)
            raise
        try:
            mfa_service.verify_authentication(user, data.validated_data["credential"], base64url_to_bytes(raw))
        except (mfa_service.MfaError, ValueError):
            return self.failed(request, user)
        return self.succeeded(request, user, keys)


# --------------------------------------------------------------------------- refresh
def _refresh_keys(request, sid: str) -> list[attempts.AttemptKey]:
    """Refresh failures are keyed like login: the session family (account), IP+family pair (both with
    backoff) and the IP alone (threshold-only, higher limit). Known and forged cookies key alike."""
    return _scoped_keys(request, "refresh", sid, settings.REFRESH_FAILURE_THRESHOLD,
                        settings.REFRESH_IP_FAILURE_THRESHOLD)


class RefreshView(APIView):
    """POST /auth/refresh/: rotate the refresh token and mint a new access token (D32).

    PUBLIC (AllowAny) because an expired access token cannot authenticate; the live Django session
    cookie plus the refresh cookie (bound to the same registry row) are the credentials. CSRF is
    enforced by the authentication class. Failure paths RETURN responses so the revocations and
    limiter counts commit (ATOMIC_REQUESTS)."""

    permission_classes = [AllowAny]
    authentication_classes = [CsrfOnlySessionAuthentication]  # CSRF only: an expired bearer must not block refresh
    throttle_classes = refresh_throttle_classes()
    throttle_scope = "refresh"

    @staticmethod
    def _deny(request, response_code: str, message: str, http_status: int = 401, *, actor=None,
              object_id="", action: str = "auth.refresh") -> Response:
        record(action, request=request, actor=actor, object_type="session", object_id=object_id,
               outcome=Outcome.DENIED)
        response = _error(request, response_code, message, http_status=http_status)
        clear_refresh_cookie(response)
        return response

    @staticmethod
    def _benign_retry(django_request, row, family, sid, now):
        """The unused successor of ``row`` when presenting ``row`` again is a benign retry, else None.

        Benign only if ALL hold: it was rotated within REFRESH_REUSE_GRACE_SECONDS, its direct successor
        exists and was never used (so the client simply lost the response), the Django session is the
        family's own, the family is active and the device binding is intact."""
        if (now - row.used_at).total_seconds() > settings.REFRESH_REUSE_GRACE_SECONDS:
            return None
        if str(family.pk) != str(sid):
            return None
        if family.revoked_at is not None or family.expires_at <= now or family.user.status != UserStatus.ACTIVE:
            return None
        successor = (RefreshToken.objects.select_for_update()
                     .filter(session=family, generation=row.generation + 1, used_at__isnull=True).first())
        if successor is None or session_state(django_request, family.user) != "VALID":
            return None
        return successor

    def post(self, request):
        django_request = request._request
        # DRF overwrites request.user with AnonymousUser when its authenticators return nobody, so
        # read the session user again from the (middleware-validated) Django session.
        session_user = get_user(django_request)
        raw = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        sid = django_request.session.get(SESSION_ROW_KEY)
        if not (session_user and session_user.is_authenticated) or not raw or not sid:
            # Anonymous SPA boots end here; not counted by the limiter.
            return _error(request, "no_session", "No active session.", http_status=401)
        if len(raw) > 128:
            raw = raw[:128]

        keys = _refresh_keys(request, str(sid))
        blocked = _reserve(request, keys)  # counted as a failure until the rotation succeeds
        if blocked is not None:
            return blocked

        row = (RefreshToken.objects.select_for_update().select_related("session__user")
               .filter(token_hash=hash_refresh_token(raw)).first())
        if row is None:
            return self._deny(request, "refresh_invalid", "Sign in again.", actor=session_user, object_id=sid)
        family = row.session
        now = timezone.now()
        benign_successor = None
        if row.used_at is not None:
            benign_successor = self._benign_retry(django_request, row, family, sid, now)
        if row.used_at is not None and benign_successor is None:
            # REUSE: a rotated token came back, so the family is compromised
            revoke_sessions(UserSession.objects.filter(pk=family.pk), RevokeReason.REFRESH_REUSE)
            django_logout(request)
            record("auth.refresh.reuse", request=request, actor=family.user, object_type="session",
                   object_id=family.pk, outcome=Outcome.DENIED)
            limiter_logger.warning("refresh token reuse: token family revoked", extra={"event": "token.refresh_reuse"})
            response = _error(request, "refresh_reuse", "Sign in again.", http_status=401)
            clear_refresh_cookie(response)
            return response
        if str(family.pk) != str(sid):  # cookie of one family presented with another's session
            revoke_sessions(UserSession.objects.filter(pk=family.pk), RevokeReason.REFRESH_BINDING)
            return self._deny(request, "refresh_invalid", "Sign in again.", actor=session_user, object_id=family.pk)
        if family.revoked_at is not None or family.expires_at <= now or family.user.status != UserStatus.ACTIVE:
            return self._deny(request, "refresh_invalid", "Sign in again.", actor=session_user, object_id=family.pk)
        if session_state(django_request, family.user) == "DRIFT":
            attempts.release(keys)  # a network change is not a guess
            handle_drift(django_request, family.user, family.pk)
            response = _error(request, "session_drift", "Your browser or network changed. Please sign in again.",
                              http_status=401)
            clear_refresh_cookie(response)
            return response

        if benign_successor is not None:
            # Lost-response retry (D32 grace window): the successor the client never received is retired and
            # its access token denied; a new generation goes out. The family stays live.
            benign_successor.used_at = now
            benign_successor.save(update_fields=["used_at", "updated_at"])
            deny_after_commit([(benign_successor.access_jti, benign_successor.access_expires_at)])
            generation = RefreshToken.objects.filter(session=family).aggregate(top=Max("generation"))["top"] + 1
        else:
            row.used_at = now
            row.save(update_fields=["used_at", "updated_at"])
            generation = row.generation + 1
        issued, new_raw = issue_tokens(family, generation=generation)
        family.last_refreshed_at = now
        family.save(update_fields=["last_refreshed_at", "updated_at"])
        _settle_success(keys)
        response = Response(token_payload(issued))
        set_refresh_cookie(response, new_raw)
        return response


# --------------------------------------------------------------------------- logout / me / profile
class LogoutView(SelfView):
    authentication_classes = [CsrfSessionAuthentication]  # works without a (valid) bearer; CSRF still enforced
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        record("auth.logout", request=request, object_type="user", object_id=request.user.pk)
        end_session(request, RevokeReason.LOGOUT)
        response = Response(status=status.HTTP_204_NO_CONTENT)
        clear_refresh_cookie(response)
        return response


class MeView(SelfView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def get(self, request):
        user = request.user
        enrol = bool(settings.MFA_REQUIRED_FOR_STAFF and not user.mfa_enabled and auth_service.is_staff_user(user))
        # An enrolment-only session gets no roles/permissions; the SPA sends it to /account/security.
        access = {"roles": [], "permissions": []} if enrol else describe_access(user)
        return Response({"id": str(user.pk), "email": user.email, "full_name": user.full_name,
                         "mfa_enabled": user.mfa_enabled, "mfa_enrolment_required": enrol, **access})


def _profile_payload(user) -> dict:
    profile = UserProfile.objects.filter(user=user).first()
    dob = profile.date_of_birth if profile else None
    return {
        "full_name": user.full_name,
        "phone": (profile.phone if profile else "") or "",
        "address": (profile.address if profile else "") or "",
        "national_id": mask_national_id(profile.national_id if profile else None),  # last 4 only
        "date_of_birth": dob.isoformat() if dob else None,  # read-only
    }


class ProfileView(SelfView):
    def get(self, request):
        return Response(_profile_payload(request.user))

    def patch(self, request):
        data = ProfileUpdateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        profile, _ = UserProfile.objects.get_or_create(user=request.user)
        for field, value in data.validated_data.items():
            setattr(profile, field, value)
        profile.save()
        record("profile.update", request=request, object_type="user", object_id=request.user.pk)
        return Response(_profile_payload(request.user))


# --------------------------------------------------------------------------- passwords
class PasswordChangeView(SelfAuthView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        data = PasswordChangeSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        user = request.user
        current, new = data.validated_data["current_password"], data.validated_data["new_password"]
        denied = _reauth_failure(request, user, current, "auth.password_change", "user", user.pk,
                                 field="current_password")
        if denied is not None:
            return denied
        if new == current:
            raise ValidationError({"new_password": ["Choose a password different from the current one."]})
        passwords.check_new_password(new, user)
        passwords.set_user_password(user, new)
        revoke_user_sessions(user, except_session_id=current_session_id(request), reason=RevokeReason.PASSWORD)
        update_session_auth_hash(request, user)  # keeps this session valid; rotates its key
        auth_service.sync_registry_key(request)
        notifications.enqueue_security_email(user.pk, "password_changed")
        record("auth.password_change", request=request, object_type="user", object_id=user.pk)
        return Response(status=status.HTTP_204_NO_CONTENT)


class PasswordResetRequestView(PublicAuthView):
    def post(self, request):
        data = PasswordResetRequestSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        email = User.objects.normalize_email(data.validated_data["email"])
        keys = _scoped_keys(request, "reset", email, settings.RESET_REQUESTS_PER_WINDOW,
                            settings.RESET_IP_REQUESTS_PER_WINDOW)
        blocked = _reserve(request, keys)  # every request counts, known address or not
        if blocked is not None:
            return blocked
        user = User.objects.filter(email=email, status=UserStatus.ACTIVE).first()
        if user is not None:
            notifications.enqueue_reset_email(user.pk)  # task mints the token; nothing secret in the queue
        record("auth.password_reset.request", request=request)  # no e-mail/identity in the row
        return Response({}, status=status.HTTP_202_ACCEPTED)  # identical for known and unknown addresses


class PasswordResetConfirmView(PublicAuthView):
    def post(self, request):
        data = PasswordResetConfirmSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        ip_keys = _scoped_keys(request, "reset_confirm", None, 0, settings.RESET_CONFIRM_FAILURE_THRESHOLD)
        blocked = _reserve(request, ip_keys)  # token guesses are counted up front
        if blocked is not None:
            return blocked
        try:
            user = passwords.consume_reset_token(data.validated_data["token"], data.validated_data["new_password"])
        except ValidationError as exc:
            # Only a bad token is a guess; a weak new password (token is valid, not burnt) is not.
            if not (isinstance(exc.detail, dict) and "token" in exc.detail):
                attempts.release(ip_keys)
            record("auth.password_reset.confirm", request=request, outcome=Outcome.DENIED)
            raise
        attempts.release(ip_keys)
        # The owner proved control of the mailbox: lift their login backoff (the IP-only key stays).
        attempts.reset([k for k in _login_keys(request, user.email) if k.kind != "ip"])
        revoke_user_sessions(user, reason=RevokeReason.PASSWORD)
        auth_service.clear_failures(user)
        notifications.enqueue_security_email(user.pk, "password_changed")
        record("auth.password_reset.confirm", request=request, actor=user, object_type="user", object_id=user.pk)
        return Response({}, status=status.HTTP_200_OK)


# --------------------------------------------------------------------------- sessions
def _active_sessions(user):
    return UserSession.objects.filter(user=user, revoked_at__isnull=True, expires_at__gt=timezone.now())


class SessionListView(SelfView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def get(self, request):
        rows = _active_sessions(request.user).order_by("-created_at", "id")
        ctx = {"current_session_id": current_session_id(request)}
        return Response(SessionSerializer(rows, many=True, context=ctx).data)


class SessionDetailView(SelfView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def delete(self, request, pk):
        row = _active_sessions(request.user).filter(pk=pk).first()  # own rows only: others' ids are 404
        if row is None:
            raise NotFound()
        is_current = str(row.pk) == current_session_id(request)
        record("auth.session.revoke", request=request, object_type="session", object_id=row.pk)
        response = Response(status=status.HTTP_204_NO_CONTENT)
        if is_current:
            end_session(request, RevokeReason.USER)
            clear_refresh_cookie(response)
        else:
            revoke_sessions(UserSession.objects.filter(pk=row.pk), RevokeReason.USER)
        return response


class SessionRevokeOthersView(SelfView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        count = revoke_user_sessions(request.user, except_session_id=current_session_id(request),
                                     reason=RevokeReason.USER)
        record("auth.session.revoke_others", request=request, object_type="user", object_id=request.user.pk)
        return Response({"revoked": count})


# --------------------------------------------------------------------------- MFA management
def _mfa_changed(request, user: User, action: str, factor_id, *, bound: bool = False) -> None:
    user.mfa_enabled = user.mfa_factors.exists()
    user.save(update_fields=["mfa_enabled", "updated_at"])
    if not user.mfa_enabled:
        recovery.delete_all(user)  # codes only make sense next to a factor (D37)
    revoke_user_sessions(user, except_session_id=current_session_id(request), reason=RevokeReason.MFA)
    if bound:  # this session just proved a factor (with the e-mailed code if it was unverified)
        enrolment.mark_session_verified(request)
    auth_service.rotate_current_session(request)
    notifications.enqueue_security_email(user.pk, "mfa_changed")
    record(action, request=request, object_type="mfa_factor", object_id=factor_id)


class FactorListView(SelfView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def get(self, request):
        rows = request.user.mfa_factors.order_by("created_at", "id")
        return Response(MfaFactorSerializer(rows, many=True).data)


class EnrolmentCodeRequestView(SelfAuthView):
    """D26: e-mail the single-use code a session without MFA needs to bind a factor."""

    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        user = request.user
        if not enrolment.code_required(request):
            raise Conflict("No enrolment code is needed in this session.")
        notifications.enqueue_enrolment_email(user.pk)  # task mints the code; nothing secret in the queue
        record("mfa.enrolment_code.request", request=request, object_type="user", object_id=user.pk)
        return Response({}, status=status.HTTP_202_ACCEPTED)


class RecoveryCodesView(SelfAuthView):
    """GET: how many codes are left. POST: replace them (password step-up, MFA accounts only); the new
    codes are returned in this response only and are never stored or logged in clear."""

    def get(self, request):
        user = request.user
        generated = recovery.generated_at(user)
        return Response({"remaining": recovery.remaining(user),
                         "generated_at": generated.isoformat() if generated else None})

    def post(self, request):
        user = request.user
        data = ReauthSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        if not user.mfa_enabled:
            raise Conflict("Set up a multi-factor method before generating recovery codes.")
        denied = _reauth_failure(request, user, data.validated_data["password"], "mfa.recovery_codes.generate",
                                 "user", user.pk)
        if denied is not None:
            return denied
        codes = recovery.generate(user)
        notifications.enqueue_security_email(user.pk, "recovery_codes_generated")
        record("mfa.recovery_codes.generate", request=request, object_type="user", object_id=user.pk)
        return Response({"codes": codes})


class TotpSetupView(SelfAuthView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        user = request.user
        if user.mfa_factors.filter(type=MfaType.TOTP).exists():
            raise Conflict("An authenticator app is already set up. Remove it first.")
        secret = mfa_service.new_totp_secret()
        request.session[mfa_service.TOTP_PENDING_KEY] = secret  # server-side session, until confirmed
        record("mfa.totp.setup", request=request, object_type="user", object_id=user.pk)
        return Response({"otpauth_uri": mfa_service.provisioning_uri(user, secret), "secret": secret})


class TotpConfirmView(SelfAuthView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        user = request.user
        data = TotpConfirmSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        denied = _reauth_failure(request, user, data.validated_data["password"], "mfa.totp.enrol", "user", user.pk)
        if denied is not None:
            return denied
        secret = request.session.get(mfa_service.TOTP_PENDING_KEY)
        if not secret:
            raise ValidationError({"code": ["Start the authenticator setup first."]})
        needs_code = enrolment.code_required(request)
        enrol_code = data.validated_data.get("enrolment_code", "")
        if needs_code and not enrolment.check_code(user, enrol_code):
            return _enrolment_code_denied(request, user, "mfa.totp.enrol")
        if not mfa_service.check_totp(f"pending:{user.pk}", secret, data.validated_data["code"]):
            record("mfa.totp.enrol", request=request, outcome=Outcome.DENIED, object_type="user", object_id=user.pk)
            return _error(request, "validation_error", "Invalid input.", fields={"code": ["Invalid or expired code."]})
        try:
            with transaction.atomic():
                factor = MfaFactor.objects.create(user=user, type=MfaType.TOTP, secret=secret)
                if needs_code:
                    _consume_enrolment_code(request, user, enrol_code)
                request.session.pop(mfa_service.TOTP_PENDING_KEY, None)
                _mfa_changed(request, user, "mfa.totp.enrol", factor.pk, bound=True)
        except _EnrolmentCodeRace:
            return _enrolment_code_denied(request, user, "mfa.totp.enrol")
        return Response(MfaFactorSerializer(factor).data, status=status.HTTP_201_CREATED)


class WebAuthnRegisterOptionsView(SelfAuthView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        if request.user.mfa_factors.filter(type=MfaType.WEBAUTHN).count() >= mfa_service.MAX_WEBAUTHN_FACTORS:
            raise Conflict("Too many passkeys registered.")
        options, challenge = mfa_service.registration_options(request.user)
        request.session[mfa_service.WEBAUTHN_REG_KEY] = bytes_to_base64url(challenge)
        return Response({"options": options})


class WebAuthnRegisterVerifyView(SelfAuthView):
    mfa_enrolment_allowed = True  # enrolment page needs it (SPEC 8.1)
    def post(self, request):
        user = request.user
        data = WebAuthnRegisterSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        denied = _reauth_failure(request, user, data.validated_data["password"], "mfa.webauthn.enrol", "user",
                                 user.pk)
        if denied is not None:
            return denied
        needs_code = enrolment.code_required(request)
        enrol_code = data.validated_data.get("enrolment_code", "")
        if needs_code and not enrolment.check_code(user, enrol_code):  # before the challenge is spent
            return _enrolment_code_denied(request, user, "mfa.webauthn.enrol")
        raw = request.session.pop(mfa_service.WEBAUTHN_REG_KEY, None)
        if not raw:
            raise ValidationError({"non_field_errors": ["Request passkey options first."]})
        try:
            with transaction.atomic():
                factor = mfa_service.verify_registration(user, data.validated_data["credential"],
                                                         base64url_to_bytes(raw))
                if needs_code:
                    _consume_enrolment_code(request, user, enrol_code)
        except (mfa_service.MfaError, ValueError):
            record("mfa.webauthn.enrol", request=request, outcome=Outcome.DENIED, object_type="user",
                   object_id=user.pk)
            return _error(request, "validation_error", "Invalid input.",
                          fields={"non_field_errors": ["The passkey could not be verified."]})
        except _EnrolmentCodeRace:
            return _enrolment_code_denied(request, user, "mfa.webauthn.enrol")
        _mfa_changed(request, user, "mfa.webauthn.enrol", factor.pk, bound=True)
        return Response(MfaFactorSerializer(factor).data, status=status.HTTP_201_CREATED)


class FactorDetailView(SelfAuthView):
    def delete(self, request, pk):
        user = request.user
        data = ReauthSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        factor = user.mfa_factors.filter(pk=pk).first()  # own factors only
        if factor is None:
            raise NotFound()
        denied = _reauth_failure(request, user, data.validated_data["password"], "mfa.remove", "mfa_factor",
                                 factor.pk)
        if denied is not None:
            return denied
        if auth_service.is_staff_user(user) and user.mfa_factors.count() <= 1:
            raise Conflict("Staff accounts must keep at least one multi-factor method.")
        factor_id = factor.pk
        with transaction.atomic():
            factor.delete()
            if not user.mfa_factors.exists():
                recovery.delete_all(user)  # codes are only meaningful next to a factor
            _mfa_changed(request, user, "mfa.remove", factor_id)
        return Response(status=status.HTTP_204_NO_CONTENT)
