"""Audit viewer serializers (WP6). Read-only: nothing here is ever used to write."""

from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from .models import AuditLog, Outcome


class AuditLogSerializer(StrictModelSerializer):
    actor_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = AuditLog
        fields = ["id", "ts", "actor_id", "actor_role", "action", "object_type", "object_id", "ip",
                  "outcome", "hash"]
        read_only_fields = fields


class AuditFilterSerializer(StrictSerializer):
    actor = serializers.UUIDField(required=False)
    action = serializers.CharField(required=False, max_length=100)  # prefix match
    outcome = serializers.ChoiceField(choices=Outcome.choices, required=False)
    object_type = serializers.CharField(required=False, max_length=64)
    object_id = serializers.CharField(required=False, max_length=64)
    # "from"/"to" are Python keywords but are the public query parameter names
    from_ = serializers.DateTimeField(required=False, source="from")
    to = serializers.DateTimeField(required=False)

    def to_internal_value(self, data):
        data = {("from_" if k == "from" else k): v for k, v in data.items()}
        return super().to_internal_value(data)
