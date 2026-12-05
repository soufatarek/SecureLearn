"""Input validation for the records API (outputs are built by services as plain dicts)."""

from rest_framework import serializers
from apps.core.serializers import StrictSerializer


class VerifyTranscriptSerializer(StrictSerializer):
    transcript_id = serializers.UUIDField()
    sha256 = serializers.RegexField(r"^[0-9a-f]{64}$", max_length=64)


class ExportRequestSerializer(StrictSerializer):
    report = serializers.ChoiceField(choices=["progress", "grades"])
    offering_id = serializers.UUIDField(required=False)
    # The SPA's JSON-only API client cannot read a CSV body: inline=true returns
    # {"filename", "row_count", "csv"} instead of a text/csv response.
    inline = serializers.BooleanField(required=False, default=False)
