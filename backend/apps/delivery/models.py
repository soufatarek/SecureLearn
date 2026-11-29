"""Course delivery: modules, content_items, announcements, forum_posts, messages, attendance.
FROZEN (see SPEC change control). All rich text is sanitised on write by SanitisedHTMLField."""

from django.conf import settings
from django.db import models

from apps.core.fields import SanitisedHTMLField
from apps.core.models import UUIDModel, enum_check
from apps.core.sanitiser import PROFILE_RICH
from apps.core.scoping import ScopePaths, via_offering


class Module(UUIDModel):
    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, related_name="modules")
    title = models.TextField()
    order_index = models.PositiveIntegerField(default=0)
    published = models.BooleanField(default=False)  # hidden from students until published

    rbac = via_offering("offering")

    class Meta:
        db_table = "modules"
        ordering = ["order_index", "created_at"]


class ContentItemType(models.TextChoices):
    PAGE = "PAGE"
    VIDEO = "VIDEO"  # url must be on settings.VIDEO_EMBED_ALLOWED_HOSTS (https)
    LINK = "LINK"  # url http(s); never fetched by the server


class ContentItem(UUIDModel):
    module = models.ForeignKey(Module, on_delete=models.PROTECT, related_name="items")
    type = models.CharField(max_length=8, choices=ContentItemType.choices)
    title = models.TextField()
    body_html_sanitised = SanitisedHTMLField(profile=PROFILE_RICH, blank=True, default="")
    url = models.URLField(max_length=2048, null=True, blank=True)

    rbac = via_offering("module__offering")

    class Meta:
        db_table = "content_items"
        constraints = [
            enum_check("type", ContentItemType, "content_items_type_valid"),
            models.CheckConstraint(
                condition=models.Q(type=ContentItemType.PAGE) | (models.Q(url__isnull=False) & ~models.Q(url="")),
                name="content_items_url_required_for_video_link",
            ),
        ]


class Announcement(UUIDModel):
    """offering NULL = university-wide public announcement (announcement.manage_public)."""

    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, null=True, blank=True,
                                 related_name="announcements")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    body_sanitised = SanitisedHTMLField()

    rbac = via_offering("offering")

    class Meta:
        db_table = "announcements"
        ordering = ["-created_at"]


class ForumPost(UUIDModel):
    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, related_name="forum_posts")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    body_sanitised = SanitisedHTMLField()

    rbac = via_offering("offering", owner=("author_id",))

    class Meta:
        db_table = "forum_posts"
        ordering = ["created_at"]


class Message(UUIDModel):
    """Private message. Postgres RLS: only author and recipient can read (core migration 0001)."""

    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="messages_sent")
    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                  related_name="messages_received")
    body_sanitised = SanitisedHTMLField()

    rbac = ScopePaths(owner=("author_id", "recipient_id"))

    class Meta:
        db_table = "messages"
        ordering = ["-created_at"]
        constraints = [models.CheckConstraint(condition=~models.Q(author=models.F("recipient")),
                                              name="messages_not_to_self")]


class AttendanceStatus(models.TextChoices):
    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    LATE = "LATE"
    EXCUSED = "EXCUSED"


class Attendance(UUIDModel):
    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, related_name="attendance")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="attendance")
    session_date = models.DateField()
    status = models.CharField(max_length=8, choices=AttendanceStatus.choices)

    rbac = via_offering("offering", owner=("user_id",))

    class Meta:
        db_table = "attendance"
        constraints = [
            enum_check("status", AttendanceStatus, "attendance_status_valid"),
            models.UniqueConstraint(fields=["offering", "user", "session_date"],
                                    name="attendance_one_per_student_session"),
        ]
