"""Serializers for user administration (WP2). Explicit field lists; no secrets or hashes."""

from __future__ import annotations

import datetime

from django.utils import timezone
from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from apps.accounts.models import User, UserProfile, UserStatus


class UserSerializer(StrictModelSerializer):
    last_login_at = serializers.DateTimeField(source="last_login", read_only=True)

    class Meta:
        model = User
        fields = ["id", "email", "full_name", "status", "mfa_enabled", "last_login_at", "created_at"]
        read_only_fields = fields


class UserLookupSerializer(StrictModelSerializer):
    class Meta:
        model = User
        fields = ["id", "full_name", "email"]
        read_only_fields = fields


class UserCreateSerializer(StrictSerializer):
    email = serializers.EmailField(max_length=254)
    full_name = serializers.CharField(max_length=200, trim_whitespace=True)

    def validate_email(self, value: str) -> str:
        return value.strip().lower()


class UserUpdateSerializer(StrictSerializer):
    full_name = serializers.CharField(max_length=200, trim_whitespace=True, required=False)
    status = serializers.ChoiceField(choices=UserStatus.values, required=False)

    def validate(self, attrs):
        if not attrs:
            raise serializers.ValidationError({"non_field_errors": ["Provide full_name and/or status."]})
        return attrs


class ProfileSerializer(StrictModelSerializer):
    """Decrypted sensitive profile. Only served by the audited admin endpoint."""

    national_id = serializers.CharField(max_length=64, allow_blank=True, allow_null=True, required=False)
    phone = serializers.CharField(max_length=32, allow_blank=True, allow_null=True, required=False)
    address = serializers.CharField(max_length=500, allow_blank=True, allow_null=True, required=False)
    date_of_birth = serializers.DateField(allow_null=True, required=False)

    class Meta:
        model = UserProfile
        fields = ["national_id", "phone", "date_of_birth", "address"]

    def validate_date_of_birth(self, value):
        if value is not None and not (datetime.date(1900, 1, 1) <= value < timezone.now().date()):
            raise serializers.ValidationError("Enter a plausible date of birth.")
        return value
