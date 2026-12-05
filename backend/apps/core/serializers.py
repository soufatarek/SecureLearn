"""Strict serializer bases (SRS M05-02, D31): unknown or read-only input keys are rejected."""

from __future__ import annotations

from collections.abc import Mapping

from rest_framework import serializers


class StrictFieldsMixin:
    """Reject any input key that is not a writable field of this serializer (M05-02).

    Errors name only the offending key, never its value."""

    def to_internal_value(self, data):
        if not isinstance(data, Mapping):
            raise serializers.ValidationError({"non_field_errors": ["Expected a JSON object."]})
        writable = {name for name, f in self.fields.items()
                    if not f.read_only and not isinstance(f, serializers.HiddenField)}
        unknown = set(data.keys()) - writable
        if unknown:
            raise serializers.ValidationError({k: ["Unknown field."] for k in sorted(unknown)})
        return super().to_internal_value(data)


class StrictSerializer(StrictFieldsMixin, serializers.Serializer):
    pass


class StrictModelSerializer(StrictFieldsMixin, serializers.ModelSerializer):
    pass
