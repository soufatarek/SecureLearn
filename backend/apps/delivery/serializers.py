"""Delivery serializers. Explicit field lists; owners (author, offering, module) are set by views from
the URL/request, never from the body. Rich text is sanitised again here so length limits apply to
what is stored (the model field sanitises on every write regardless)."""

from __future__ import annotations

import datetime

from django.utils import timezone
from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from apps.core.sanitiser import PROFILE_BASIC, PROFILE_RICH, sanitise_html

from .models import Announcement, Attendance, AttendanceStatus, ContentItem, ContentItemType, ForumPost, Message, Module
from .validators import validate_link_url, validate_video_url

MAX_PAGE_CHARS = 200_000
MAX_POST_CHARS = 10_000
MAX_MESSAGE_CHARS = 5_000
MAX_ATTENDANCE_RECORDS = 500


def _clean_required(value: str, profile: str = PROFILE_BASIC) -> str:
    clean = sanitise_html(value, profile)
    if not clean.strip():
        raise serializers.ValidationError("This field may not be empty.")
    return clean


# ------------------------------------------------------------------ content
class ContentItemSerializer(StrictModelSerializer):
    module_id = serializers.UUIDField(read_only=True)
    title = serializers.CharField(max_length=255)
    body_html_sanitised = serializers.CharField(max_length=MAX_PAGE_CHARS, required=False, allow_blank=True)
    url = serializers.CharField(max_length=2048, required=False, allow_null=True, allow_blank=True)

    class Meta:
        model = ContentItem
        fields = ["id", "module_id", "type", "title", "body_html_sanitised", "url", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_body_html_sanitised(self, value):
        return sanitise_html(value, PROFILE_RICH)

    def validate(self, attrs):
        current = self.instance.type if self.instance else None
        item_type = attrs.get("type", current)
        if current and item_type != current:
            raise serializers.ValidationError({"type": "The type of an item cannot be changed."})
        if item_type == ContentItemType.PAGE:
            attrs["url"] = None
            return attrs
        url = attrs.get("url", self.instance.url if self.instance else None)
        if not url:
            raise serializers.ValidationError({"url": "A URL is required for this content type."})
        try:
            if item_type == ContentItemType.VIDEO:
                validate_video_url(url)
            else:
                validate_link_url(url)
        except serializers.ValidationError as exc:
            raise serializers.ValidationError({"url": exc.detail}) from None
        attrs["url"] = url
        attrs["body_html_sanitised"] = ""  # VIDEO/LINK carry no HTML
        return attrs


class ModuleSerializer(StrictModelSerializer):
    offering_id = serializers.UUIDField(read_only=True)
    title = serializers.CharField(max_length=255)
    items = ContentItemSerializer(many=True, read_only=True)

    class Meta:
        model = Module
        fields = ["id", "offering_id", "title", "order_index", "published", "items", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]
        extra_kwargs = {"order_index": {"max_value": 100_000}}


# ------------------------------------------------------------------ announcements / forum
class PublicAnnouncementSerializer(StrictModelSerializer):
    """Anonymous view: no author, no offering."""

    class Meta:
        model = Announcement
        fields = ["id", "body_sanitised", "created_at"]
        read_only_fields = fields


class AnnouncementSerializer(StrictModelSerializer):
    offering_id = serializers.UUIDField(read_only=True)
    author_name = serializers.CharField(source="author.full_name", read_only=True)
    body_sanitised = serializers.CharField(max_length=MAX_POST_CHARS)

    class Meta:
        model = Announcement
        fields = ["id", "offering_id", "author_name", "body_sanitised", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_body_sanitised(self, value):
        return _clean_required(value)


class ForumPostSerializer(StrictModelSerializer):
    offering_id = serializers.UUIDField(read_only=True)
    author_id = serializers.UUIDField(read_only=True)
    author_name = serializers.CharField(source="author.full_name", read_only=True)
    body_sanitised = serializers.CharField(max_length=MAX_POST_CHARS)

    class Meta:
        model = ForumPost
        fields = ["id", "offering_id", "author_id", "author_name", "body_sanitised", "created_at"]
        read_only_fields = ["id", "created_at"]

    def validate_body_sanitised(self, value):
        return _clean_required(value)


# ------------------------------------------------------------------ messages
class MessageSerializer(StrictModelSerializer):
    author_id = serializers.UUIDField(read_only=True)
    recipient_id = serializers.UUIDField(read_only=True)
    author_name = serializers.CharField(source="author.full_name", read_only=True)
    recipient_name = serializers.CharField(source="recipient.full_name", read_only=True)

    class Meta:
        model = Message
        fields = ["id", "author_id", "author_name", "recipient_id", "recipient_name", "body_sanitised", "created_at"]
        read_only_fields = fields


class MessageCreateSerializer(StrictSerializer):
    recipient_id = serializers.UUIDField()
    body = serializers.CharField(max_length=MAX_MESSAGE_CHARS)

    def validate_body(self, value):
        return _clean_required(value)


class ContactSerializer(StrictSerializer):
    id = serializers.UUIDField(read_only=True)
    full_name = serializers.CharField(read_only=True)


# ------------------------------------------------------------------ attendance
class AttendanceSerializer(StrictModelSerializer):
    user_id = serializers.UUIDField(read_only=True)
    user_name = serializers.CharField(source="user.full_name", read_only=True)

    class Meta:
        model = Attendance
        fields = ["id", "user_id", "user_name", "session_date", "status"]
        read_only_fields = fields


class AttendanceRecordSerializer(StrictSerializer):
    user_id = serializers.UUIDField()
    status = serializers.ChoiceField(choices=AttendanceStatus.choices)


class AttendanceBulkSerializer(StrictSerializer):
    session_date = serializers.DateField()
    records = AttendanceRecordSerializer(many=True, allow_empty=False, max_length=MAX_ATTENDANCE_RECORDS)

    def validate_session_date(self, value: datetime.date):
        if value > timezone.now().date():
            raise serializers.ValidationError("The session date cannot be in the future.")
        return value

    def validate_records(self, records):
        ids = [r["user_id"] for r in records]
        if len(ids) != len(set(ids)):
            raise serializers.ValidationError("Each student may appear only once.")
        return records
