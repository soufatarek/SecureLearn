"""privacy API serializers (WP6)."""

from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from apps.accounts.models import Consent, ConsentPurpose

from .models import DataSubjectRequest, DsrStatus, DsrType


class ConsentSerializer(StrictModelSerializer):
    class Meta:
        model = Consent
        fields = ["id", "purpose", "granted_at", "withdrawn_at"]
        read_only_fields = fields


class ConsentGrantSerializer(StrictSerializer):
    purpose = serializers.ChoiceField(choices=ConsentPurpose.choices)


class DsrSerializer(StrictModelSerializer):
    class Meta:
        model = DataSubjectRequest
        fields = ["id", "type", "status", "details", "handler_note", "created_at", "completed_at"]
        read_only_fields = fields


class DsrCreateSerializer(StrictSerializer):
    type = serializers.ChoiceField(choices=DsrType.choices)
    details = serializers.CharField(max_length=5000, allow_blank=True, required=False, default="")


class DsrManageSerializer(StrictModelSerializer):
    user_id = serializers.UUIDField(read_only=True)
    user_name = serializers.CharField(source="user.full_name", read_only=True)

    class Meta:
        model = DataSubjectRequest
        fields = ["id", "user_id", "user_name", "type", "status", "details", "handler_note", "handled_by", "created_at",
                  "completed_at"]
        read_only_fields = fields


class DsrProcessSerializer(StrictSerializer):
    status = serializers.ChoiceField(choices=[DsrStatus.IN_PROGRESS, DsrStatus.COMPLETED, DsrStatus.REJECTED])
    # Stored in data_subject_requests.handler_note (plain text; rendered as text by the SPA).
    note = serializers.CharField(max_length=2000, allow_blank=True, required=False, default="")
