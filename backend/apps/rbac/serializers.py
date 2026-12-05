"""Serializers for the grants / roles / access-review API (WP2). Explicit field lists only."""

from __future__ import annotations

from django.utils import timezone
from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from .models import RoleCode, ScopeType, UserRole


class GrantSerializer(StrictModelSerializer):
    """Read-only view of a grant. Never accepts input (grants are created by GrantCreateSerializer)."""

    user_id = serializers.UUIDField(read_only=True)
    user_email = serializers.CharField(source="user.email", read_only=True)
    user_full_name = serializers.CharField(source="user.full_name", read_only=True)
    role = serializers.CharField(source="role.code", read_only=True)
    granted_by_id = serializers.UUIDField(read_only=True)
    active = serializers.SerializerMethodField()

    class Meta:
        model = UserRole
        fields = ["id", "user_id", "user_email", "user_full_name", "role", "scope_type", "scope_id",
                  "granted_by_id", "valid_from", "valid_to", "active"]
        read_only_fields = fields

    def get_active(self, obj: UserRole) -> bool:
        return obj.is_active_at()


class GrantCreateSerializer(StrictSerializer):
    """Input for POST /rbac/grants/. ``granted_by`` and ``valid_from`` are server-set (R-OWNER, R-TIME)."""

    user_id = serializers.UUIDField()
    role = serializers.ChoiceField(choices=RoleCode.values)
    scope_type = serializers.ChoiceField(choices=ScopeType.values)
    scope_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    valid_to = serializers.DateTimeField(required=False, allow_null=True, default=None)

    def validate(self, attrs):
        if attrs["scope_type"] == ScopeType.UNIVERSITY:
            if attrs.get("scope_id") is not None:
                raise serializers.ValidationError({"scope_id": ["Must be empty for UNIVERSITY scope."]})
        elif attrs.get("scope_id") is None:
            raise serializers.ValidationError({"scope_id": ["Required for this scope type."]})
        valid_to = attrs.get("valid_to")
        if valid_to is not None and valid_to <= timezone.now():
            raise serializers.ValidationError({"valid_to": ["Must be in the future."]})
        return attrs


class ReviewItemSerializer(StrictSerializer):
    """Output row of the termly access review (built from annotated dicts, never from user input)."""

    id = serializers.UUIDField()
    user_id = serializers.UUIDField()
    user_email = serializers.CharField()
    user_full_name = serializers.CharField()
    role = serializers.CharField()
    scope_type = serializers.CharField()
    scope_id = serializers.UUIDField(allow_null=True)
    valid_from = serializers.DateTimeField()
    valid_to = serializers.DateTimeField(allow_null=True)
    last_reviewed_at = serializers.DateTimeField(allow_null=True)
    expired = serializers.BooleanField()
    unreviewed = serializers.BooleanField()
    no_expiry = serializers.BooleanField()
    is_own = serializers.BooleanField()
