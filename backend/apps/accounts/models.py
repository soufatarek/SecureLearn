"""Identity tables: users, user_profiles, mfa_factors, mfa_recovery_codes, sessions, refresh_tokens, password_resets,
consents.

FROZEN by the foundation: developers add views/services, not columns. Schema changes go
through design review (see docs/SPEC.md, "Change control").
"""

import uuid

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.db.models.functions import Lower

from apps.core.fields import EncryptedDateField, EncryptedTextField
from apps.core.models import TimeStampedModel, UUIDModel, enum_check
from apps.core.scoping import ScopePaths


class UserStatus(models.TextChoices):
    ACTIVE = "ACTIVE"
    LOCKED = "LOCKED"  # locked by an administrator (temporary lockout uses locked_until)
    SUSPENDED = "SUSPENDED"
    DELETED = "DELETED"  # soft delete / GDPR erasure (row anonymised, kept for FKs)


class UserManager(BaseUserManager):
    use_in_migrations = True

    def normalize_email(self, email):
        return (email or "").strip().lower()

    def get_by_natural_key(self, username):
        return self.get(email=self.normalize_email(username))  # stored normalised; see save()

    def create_user(self, email, password=None, full_name="", **extra):
        if not email:
            raise ValueError("email is required")
        user = self.model(email=self.normalize_email(email), full_name=full_name, **extra)
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    """Custom user. No Django admin, no is_superuser: all privilege comes from user_roles."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(max_length=254, unique=True)
    password = models.CharField(max_length=256, db_column="password_hash")  # Argon2id encoded hash
    full_name = models.TextField()
    status = models.CharField(max_length=16, choices=UserStatus.choices, default=UserStatus.ACTIVE)
    mfa_enabled = models.BooleanField(default=False)
    failed_logins = models.IntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    last_login = models.DateTimeField(null=True, blank=True, db_column="last_login_at")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = ["full_name"]

    rbac = ScopePaths(owner=("id",))

    class Meta:
        db_table = "users"
        constraints = [
            models.UniqueConstraint(Lower("email"), name="users_email_ci_unique"),
            enum_check("status", UserStatus, "users_status_valid"),
            models.CheckConstraint(condition=models.Q(failed_logins__gte=0), name="users_failed_logins_gte_0"),
        ]

    def __str__(self) -> str:
        return f"User({self.pk})"  # never leak email into logs via repr

    @property
    def is_active(self) -> bool:  # used by ModelBackend and SessionBoundJWTAuthentication
        return self.status == UserStatus.ACTIVE

    def save(self, *args, **kwargs):
        self.email = (self.email or "").strip().lower()
        super().save(*args, **kwargs)


class UserProfile(TimeStampedModel):
    """Sensitive personal data. Every column is AES-256-GCM encrypted (apps.core.crypto)."""

    user = models.OneToOneField(User, primary_key=True, on_delete=models.CASCADE, related_name="profile",
                                db_column="user_id")
    national_id = EncryptedTextField(db_column="national_id_enc")
    phone = EncryptedTextField(db_column="phone_enc")
    date_of_birth = EncryptedDateField(db_column="date_of_birth_enc")
    address = EncryptedTextField(db_column="address_enc")

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "user_profiles"


class MfaType(models.TextChoices):
    TOTP = "TOTP"
    WEBAUTHN = "WEBAUTHN"


class MfaFactor(UUIDModel):
    """secret_enc: TOTP base32 secret, or for WEBAUTHN a JSON string
    {"public_key": b64url, "sign_count": int, "transports": [...]} (encrypted either way)."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="mfa_factors")
    type = models.CharField(max_length=16, choices=MfaType.choices)
    secret = EncryptedTextField(db_column="secret_enc")
    credential_id = models.TextField(null=True, blank=True)  # WebAuthn credential id (base64url)

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "mfa_factors"
        constraints = [
            enum_check("type", MfaType, "mfa_factors_type_valid"),
            models.UniqueConstraint(fields=["credential_id"], condition=models.Q(credential_id__isnull=False),
                                    name="mfa_factors_credential_id_unique"),
            models.CheckConstraint(
                condition=models.Q(type=MfaType.TOTP) | models.Q(credential_id__isnull=False),
                name="mfa_factors_webauthn_has_credential",
            ),
        ]


class MfaRecoveryCode(UUIDModel):
    """One single-use MFA recovery code (D37). Only an Argon2id hash is stored; the raw code is shown once."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.CharField(max_length=256)  # Argon2id encoded string (RecoveryCodeHasher)
    used_at = models.DateTimeField(null=True, blank=True)

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "mfa_recovery_codes"
        indexes = [models.Index(fields=["user", "used_at"], name="recovery_user_used_idx")]


class RevokeReason(models.TextChoices):
    LOGOUT = "LOGOUT"
    USER = "USER"
    PASSWORD = "PASSWORD"  # nosec B105 -- enum label / OAuth token_type, not a secret
    MFA = "MFA"
    ADMIN = "ADMIN"
    REFRESH_REUSE = "REFRESH_REUSE"
    REFRESH_BINDING = "REFRESH_BINDING"
    DEVICE_DRIFT = "DEVICE_DRIFT"
    SUPERSEDED = "SUPERSEDED"
    ERASURE = "ERASURE"
    RECOVERY = "RECOVERY"


class UserSession(UUIDModel):
    """Server-side registry of login sessions ("see and end your sessions") = the token FAMILY.

    session_key_hash = SHA-256 hex of the Django session key (the raw key is never stored here).
    SessionPolicyMiddleware rejects any session whose row is missing, revoked, expired or whose
    device binding drifted, so revocation works even though session data lives in Redis. The access
    JWT's ``sid`` claim is this row's id; the rotating refresh tokens hang off it (RefreshToken).
    """

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sessions")
    session_key_hash = models.CharField(max_length=64, unique=True)
    device_hash = models.CharField(max_length=64, blank=True, default="")  # HMAC, never output (D33)
    ua_family = models.CharField(max_length=64, blank=True, default="")
    ip = models.GenericIPAddressField(null=True, blank=True)
    expires_at = models.DateTimeField()
    last_refreshed_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=32, blank=True, default="")

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "sessions"
        indexes = [models.Index(fields=["user", "revoked_at"], name="sessions_user_active_idx")]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(revoke_reason="") | models.Q(revoke_reason__in=[c.value for c in RevokeReason]),
                name="sessions_revoke_reason_valid",
            ),
        ]


class RefreshToken(UUIDModel):
    """One refresh token of a family. Only the SHA-256 of the cookie value is stored.

    used_at is set when the token is rotated (NULL = the current token); presenting a used one
    again is reuse and revokes the whole family."""

    session = models.ForeignKey(UserSession, on_delete=models.CASCADE, related_name="refresh_tokens")
    token_hash = models.CharField(max_length=64, unique=True)
    generation = models.PositiveIntegerField()
    used_at = models.DateTimeField(null=True, blank=True)
    access_jti = models.CharField(max_length=32)
    access_expires_at = models.DateTimeField()

    rbac = ScopePaths(owner=("session__user_id",))

    class Meta:
        db_table = "refresh_tokens"
        constraints = [models.UniqueConstraint(fields=["session", "generation"], name="refresh_tokens_one_per_generation")]
        indexes = [models.Index(fields=["session", "used_at"], name="refresh_session_used_idx")]


class PasswordReset(UUIDModel):
    """Single use, 15 minute expiry. Only SHA-256 of the emailed token is stored."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="password_resets")
    token_hash = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "password_resets"


class ConsentPurpose(models.TextChoices):
    PRIVACY_NOTICE = "PRIVACY_NOTICE"  # acknowledgement of the privacy notice
    EMAIL_NOTIFICATIONS = "EMAIL_NOTIFICATIONS"
    ANALYTICS = "ANALYTICS"
    RESEARCH = "RESEARCH"


class Consent(UUIDModel):
    """GDPR proof of consent. Withdrawal sets withdrawn_at; a new grant is a new row."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="consents")
    purpose = models.CharField(max_length=32, choices=ConsentPurpose.choices)
    granted_at = models.DateTimeField()
    withdrawn_at = models.DateTimeField(null=True, blank=True)

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "consents"
        constraints = [
            enum_check("purpose", ConsentPurpose, "consents_purpose_valid"),
            models.UniqueConstraint(fields=["user", "purpose"], condition=models.Q(withdrawn_at__isnull=True),
                                    name="consents_one_active_per_purpose"),
            models.CheckConstraint(
                condition=models.Q(withdrawn_at__isnull=True) | models.Q(withdrawn_at__gte=models.F("granted_at")),
                name="consents_withdrawn_after_granted",
            ),
        ]
