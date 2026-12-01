"""Request/response shapes for /api/v1/auth/. Explicit field lists only (R-SERIALIZER)."""

from __future__ import annotations

from rest_framework import serializers

from apps.accounts.models import MfaFactor, UserSession

PASSWORD_MAX = 256  # mirrors MaximumLengthValidator; bounds hashing cost


class _Strict(serializers.Serializer):
    """Rejects unknown keys so typos and mass-assignment attempts are visible."""

    def to_internal_value(self, data):
        if isinstance(data, dict):
            unknown = set(data) - set(self.fields)
            if unknown:
                raise serializers.ValidationError({key: ["Unknown field."] for key in sorted(unknown)})
        return super().to_internal_value(data)


def _password_field(**kwargs):
    return serializers.CharField(max_length=PASSWORD_MAX, trim_whitespace=False, write_only=True, **kwargs)


class LoginSerializer(_Strict):
    email = serializers.EmailField(max_length=254)
    password = _password_field()
    turnstile_token = serializers.CharField(max_length=2048, required=False, allow_blank=True, write_only=True)


class TotpCodeSerializer(_Strict):
    code = serializers.CharField(max_length=12, trim_whitespace=True)


class WebAuthnCredentialSerializer(_Strict):
    credential = serializers.DictField()


def _enrolment_code_field():
    """Required from a session that has not passed a second factor (D26); ignored otherwise."""
    return serializers.CharField(max_length=128, required=False, allow_blank=True, trim_whitespace=True,
                                 write_only=True)


class TotpConfirmSerializer(_Strict):
    code = serializers.CharField(max_length=12, trim_whitespace=True)
    password = _password_field()
    enrolment_code = _enrolment_code_field()


class WebAuthnRegisterSerializer(_Strict):
    credential = serializers.DictField()
    password = _password_field()
    enrolment_code = _enrolment_code_field()


class PasswordChangeSerializer(_Strict):
    current_password = _password_field()
    new_password = _password_field()


class PasswordResetRequestSerializer(_Strict):
    email = serializers.EmailField(max_length=254)


class PasswordResetConfirmSerializer(_Strict):
    token = serializers.CharField(max_length=128)
    new_password = _password_field()


class ReauthSerializer(_Strict):
    password = _password_field()


class ProfileUpdateSerializer(_Strict):
    """Only phone and address are editable; national ID and date of birth are not."""

    phone = serializers.CharField(max_length=32, required=False, allow_blank=True)
    address = serializers.CharField(max_length=500, required=False, allow_blank=True)


class SessionSerializer(serializers.ModelSerializer):
    current = serializers.SerializerMethodField()

    class Meta:
        model = UserSession
        fields = ["id", "ip", "created_at", "expires_at", "current"]
        read_only_fields = fields

    def get_current(self, obj) -> bool:
        return str(obj.pk) == self.context.get("current_session_id")


class MfaFactorSerializer(serializers.ModelSerializer):
    class Meta:
        model = MfaFactor
        fields = ["id", "type", "created_at"]  # never the secret or credential id
        read_only_fields = fields


def mask_national_id(value: str | None) -> str:
    if not value:
        return ""
    return "*" * max(len(value) - 4, 0) + value[-4:]
