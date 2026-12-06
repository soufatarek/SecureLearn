"""User administration and system settings (WP2). See docs/SPEC.md section 8.2.

* Users list/detail/update are scoped through ``ScopedQuerysetMixin``. ``User`` only declares an owner
  path, so only UNIVERSITY-scoped holders reach other people's accounts (deny by default).
* ``lookup`` is the documented exception: it returns id, name and email of ACTIVE users to any holder of
  ``user.lookup`` (e.g. a HoD assigning instructors), needs >= 3 characters and returns <= 20 rows.
* Every state change and every sensitive read is audited with ids only (no personal data).
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import os
import secrets

from django.conf import settings
from django.core.mail import send_mail
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models import Q
from django.utils import timezone
from rest_framework import exceptions, mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import PasswordReset, RevokeReason, User, UserProfile, UserStatus
from apps.accounts.services.sessions import revoke_user_sessions
from apps.audit.services import Outcome, record
from apps.core.exceptions import Conflict
from apps.core.params import enum_param
from apps.rbac import catalogue
from apps.rbac.models import RoleCode, ScopeType, UserRole
from apps.rbac.permissions import ScopedQuerysetMixin
from apps.rbac.services import UNIVERSITY, grant_role, matching_roles, require

from .serializers import (
    ProfileSerializer,
    UserCreateSerializer,
    UserLookupSerializer,
    UserSerializer,
    UserUpdateSerializer,
)

logger = logging.getLogger("securelearn.admin")

ACCOUNT_SETUP_TTL_SECONDS = 24 * 60 * 60  # onboarding link validity (password-reset token flow)


def _active_roles_of(user: User) -> set[str]:
    now = timezone.now()
    return set(
        UserRole.objects.filter(user=user, valid_from__lte=now)
        .filter(Q(valid_to__isnull=True) | Q(valid_to__gt=now))
        .values_list("role__code", flat=True)
    )


def _active_sysadmin_ids() -> list:
    now = timezone.now()
    return list(
        UserRole.objects.filter(role__code=RoleCode.SYSADMIN, user__status=UserStatus.ACTIVE, valid_from__lte=now)
        .filter(Q(valid_to__isnull=True) | Q(valid_to__gt=now))
        .values_list("user_id", flat=True)
        .distinct()
    )


def _send_setup_email(user_id, email: str, token: str) -> None:
    """Never logs the token or the address. Failure must not undo the (committed) account."""
    link = f"{settings.FRONTEND_ORIGIN}/password/reset#token={token}"
    try:
        send_mail(
            "Set your SecureLearn password",
            f"An account has been created for you. Set your password within 24 hours:\n\n{link}\n",
            settings.DEFAULT_FROM_EMAIL,
            [email],
            fail_silently=False,
        )
    except Exception:  # noqa: BLE001 - mail outage must not break the request
        logger.warning("account setup email failed", extra={"event": "admin.user.setup_email_failed",
                                                             "object_id": str(user_id)})


def _assert_manageable(request, target: User, action: str) -> None:
    """Least privilege: you may only manage accounts whose roles you could grant yourself
    (a registrar can edit students/instructors, not auditors or administrators)."""
    allowed = set().union(*(catalogue.GRANTABLE_ROLES["role.grant"].get(r, set())
                            for r in matching_roles(request.user, "user.update", UNIVERSITY)))
    if not _active_roles_of(target) <= allowed:
        record(action, request=request, object_type="user", object_id=target.pk, outcome=Outcome.DENIED)
        raise exceptions.PermissionDenied("You may not manage this account")


class UserAdminViewSet(ScopedQuerysetMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                       viewsets.GenericViewSet):
    allowed_query_params = ("q", "status",)
    serializer_class = UserSerializer
    queryset = User.objects.order_by("email", "id")
    required_permissions = {
        "list": "user.view",
        "retrieve": "user.view",
        "create": "user.create",
        "partial_update": "user.update",
        "lookup": "user.lookup",
        "profile": "profile.view_sensitive",
    }
    http_method_names = ["get", "post", "patch", "head", "options"]

    # ------------------------------------------------------------------ queries
    def get_queryset(self):
        qs = super().get_queryset()
        if self.action == "list":
            q = (self.request.query_params.get("q") or "").strip()
            if len(q) > 100:
                raise exceptions.ValidationError({"q": ["Too long."]})
            if q:
                qs = qs.filter(Q(email__icontains=q) | Q(full_name__icontains=q))
            st = enum_param(self.request, "status", UserStatus.values)
            if st:
                qs = qs.filter(status=st)
        return qs

    @action(detail=False, methods=["get"], url_path="lookup")
    def lookup(self, request):
        q = (request.query_params.get("q") or "").strip()
        if len(q) < 3 or len(q) > 100:
            raise exceptions.ValidationError({"q": ["Enter between 3 and 100 characters."]})
        users = User.objects.filter(status=UserStatus.ACTIVE).filter(
            Q(email__icontains=q) | Q(full_name__icontains=q)
        ).order_by("full_name", "id")[:20]
        return Response(UserLookupSerializer(users, many=True).data)

    # ------------------------------------------------------------------ create
    def create(self, request):
        require(request.user, "user.create", UNIVERSITY)
        ser = UserCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        email, full_name = ser.validated_data["email"], ser.validated_data["full_name"]
        if User.objects.filter(email__iexact=email).exists():
            raise Conflict("An account with this email already exists.")
        with transaction.atomic():
            user = User.objects.create_user(email=email, full_name=full_name)  # unusable password
            grant_role(user=user, role_code=RoleCode.STUDENT, scope_type=ScopeType.UNIVERSITY,
                       granted_by=request.user, via_permission="role.grant")
            token = secrets.token_urlsafe(32)
            PasswordReset.objects.create(
                user=user, token_hash=hashlib.sha256(token.encode("ascii")).hexdigest(),
                expires_at=timezone.now() + datetime.timedelta(seconds=ACCOUNT_SETUP_TTL_SECONDS),
            )
            record("user.create", request=request, object_type="user", object_id=user.pk)
            transaction.on_commit(lambda: _send_setup_email(user.pk, email, token))
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)

    # ------------------------------------------------------------------ update
    def partial_update(self, request, pk=None):
        target = self.get_object()
        ser = UserUpdateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = ser.validated_data
        actor = request.user

        _assert_manageable(request, target, "user.update")
        if target.status == UserStatus.DELETED:
            raise Conflict("A closed account cannot be changed.")

        new_status = data.get("status")
        changed_status = new_status is not None and new_status != target.status
        if new_status is not None and target.pk == actor.pk:
            record("user.status", request=request, object_type="user", object_id=target.pk, outcome=Outcome.DENIED)
            raise exceptions.PermissionDenied("You cannot change your own account status")
        if changed_status and new_status != UserStatus.ACTIVE:
            sysadmins = _active_sysadmin_ids()
            if target.pk in sysadmins and len(sysadmins) <= 1:
                raise Conflict("The last active SYSADMIN account cannot be disabled.")

        fields = ["updated_at"]
        unlocked = False
        if "full_name" in data and data["full_name"] != target.full_name:
            target.full_name = data["full_name"]
            fields.append("full_name")
            record("user.update", request=request, object_type="user", object_id=target.pk)
        if new_status is not None:
            if new_status == UserStatus.ACTIVE and (changed_status or target.failed_logins or target.locked_until):
                unlocked = not changed_status
                target.failed_logins = 0
                target.locked_until = None
                fields += ["failed_logins", "locked_until"]
            if changed_status:
                target.status = new_status
                fields.append("status")
        target.save(update_fields=fields)
        if changed_status:
            if new_status != UserStatus.ACTIVE:
                revoke_user_sessions(target, reason=RevokeReason.ADMIN)
            record("user.status", request=request, object_type="user", object_id=target.pk)
        elif unlocked:
            record("user.unlock", request=request, object_type="user", object_id=target.pk)
        return Response(UserSerializer(target).data)

    # ------------------------------------------------------------------ sensitive profile
    @action(detail=True, methods=["get", "patch"], url_path="profile")
    def profile(self, request, pk=None):
        target = self.get_object()
        profile = UserProfile.objects.filter(user=target).first()
        if request.method == "GET":
            if profile is None:
                raise exceptions.NotFound()
            record("profile.view_sensitive", request=request, object_type="user_profile", object_id=target.pk)
            return Response(ProfileSerializer(profile).data)

        require(request.user, "user.update", UNIVERSITY)
        _assert_manageable(request, target, "profile.update")
        if target.status == UserStatus.DELETED:
            raise Conflict("A closed account cannot be changed.")
        ser = ProfileSerializer(profile, data=request.data, partial=True)
        ser.is_valid(raise_exception=True)
        if profile is None:
            missing = {f: ["Required to create a profile."] for f in ProfileSerializer.Meta.fields
                       if f not in ser.validated_data}
            if missing:
                raise exceptions.ValidationError(missing)
            profile = UserProfile(user=target)
            for field, value in ser.validated_data.items():
                setattr(profile, field, value)
            profile.save()
        else:
            ser.save()
        record("profile.update", request=request, object_type="user_profile", object_id=target.pk)
        return Response(ProfileSerializer(profile).data)


class SystemSettingsView(APIView):
    """Non-secret settings and health. Never returns key material, secrets, hosts or credentials."""

    required_permissions = {"GET": "system.view_settings"}

    def get(self, request):
        executor = MigrationExecutor(connection)
        pending = len(executor.migration_plan(executor.loader.graph.leaf_nodes()))
        rates = settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_RATES", {})
        record("system.view_settings", request=request, object_type="system")
        return Response({
            "version": getattr(settings, "APP_VERSION", "0.1.0"),
            "environment": (os.environ.get("DJANGO_SETTINGS_MODULE") or "unknown").rsplit(".", 1)[-1],
            "debug": bool(settings.DEBUG),
            "hibp_enabled": bool(settings.HIBP_ENABLED),
            "mfa_required_for_staff": bool(settings.MFA_REQUIRED_FOR_STAFF),
            "session": {
                "idle_timeout_seconds": settings.SESSION_COOKIE_AGE,
                "absolute_timeout_seconds": settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS,
            },
            "lockout": {
                "threshold": settings.LOGIN_LOCKOUT_THRESHOLD,
                "window_seconds": settings.LOGIN_LOCKOUT_WINDOW_SECONDS,
                "captcha_threshold": settings.LOGIN_CAPTCHA_THRESHOLD,
            },
            "throttle_rates": {str(k): str(v) for k, v in rates.items()},
            "encryption_active_key_id": settings.FIELD_ENCRYPTION_ACTIVE_KEY,
            "database_vendor": connection.vendor,
            "unapplied_migrations": pending,
        })
