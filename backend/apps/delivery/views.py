"""Course delivery API (SPEC 8.4). Every queryset is narrowed with rbac.scope_filter so out-of-scope
ids are 404; create actions verify the parent with the action's permission (R-PARENT); owners are set
from request.user / URL (R-OWNER); writes are audited (R-AUDIT)."""

from __future__ import annotations

import datetime

from django.db.models import Prefetch
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import status
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.academics.models import CourseOffering, Enrolment
from apps.accounts.models import User, UserStatus
from apps.audit.services import Outcome, record
from apps.core.exceptions import Conflict
from apps.core.params import enum_param
from apps.rbac import services as rbac
from apps.rbac.permissions import IsActiveUser, ScopedPermission

from apps.assessment.services.common import deny_if_student_rule
from apps.assessment.services.grading import forbid_own_record

from . import services
from .models import Announcement, Attendance, ContentItem, ForumPost, Message, Module
from .serializers import (
    AnnouncementSerializer, AttendanceBulkSerializer, AttendanceSerializer, ContactSerializer,
    ContentItemSerializer, ForumPostSerializer, MessageCreateSerializer, MessageSerializer, ModuleSerializer,
    PublicAnnouncementSerializer,
)
from .services import holds_at, offering_for, paginate, staff_get, staff_offering_for

FORUM_AUTHOR_DELETE_WINDOW = datetime.timedelta(minutes=15)
UNIVERSITY = rbac.UNIVERSITY

MODULE_VIEW = ("content.view", "content.view_enrolled")
ANNOUNCE_VIEW = ("announcement.view", "announcement.view_enrolled")
FORUM_VIEW = ("forum.view", "forum.view_enrolled")
FORUM_POST = ("forum.post", "forum.post_enrolled")
FORUM_DELETE = ("forum.moderate", "forum.post", "forum.post_enrolled")


def _bad_json(request):
    if not isinstance(request.data, dict):
        raise ValidationError({"non_field_errors": ["A JSON object is required."]})


def _public_announcements():
    return Announcement.objects.filter(offering__isnull=True)


# ------------------------------------------------------------------ public announcements
class PublicAnnouncementListView(APIView):
    """PUBLIC (reviewed exception): university-wide announcements, no personal data."""
    paginated = True

    permission_classes = [AllowAny]

    def get(self, request):
        qs = _public_announcements().order_by("-created_at", "id")
        return paginate(request, qs, PublicAnnouncementSerializer)


class PublicAnnouncementManageView(APIView):
    required_permissions = {"POST": "announcement.manage_public"}

    def post(self, request):
        _bad_json(request)
        rbac.require(request.user, "announcement.manage_public", UNIVERSITY)
        ser = AnnouncementSerializer(data=request.data, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save(offering=None, author=request.user)
        record("announcement.create_public", request=request, object_type="announcement", object_id=obj.pk)
        return Response(AnnouncementSerializer(obj).data, status=status.HTTP_201_CREATED)


class PublicAnnouncementDetailView(APIView):
    required_permissions = {"PATCH": "announcement.manage_public", "DELETE": "announcement.manage_public"}

    def _get(self, request, pk):
        rbac.require(request.user, "announcement.manage_public", UNIVERSITY)
        return get_object_or_404(_public_announcements().select_related("author"), pk=pk)

    def patch(self, request, pk):
        _bad_json(request)
        obj = self._get(request, pk)
        ser = AnnouncementSerializer(obj, data=request.data, partial=True, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save()
        record("announcement.update_public", request=request, object_type="announcement", object_id=obj.pk)
        return Response(AnnouncementSerializer(obj).data)

    def delete(self, request, pk):
        obj = self._get(request, pk)
        pk_value = obj.pk
        obj.delete()
        record("announcement.delete_public", request=request, object_type="announcement", object_id=pk_value)
        return Response(status=status.HTTP_204_NO_CONTENT)


# ------------------------------------------------------------------ modules
class ModuleListCreateView(APIView):
    paginated = True
    required_permissions = {"GET": MODULE_VIEW, "POST": "content.manage"}

    def get(self, request, offering_id):
        offering = offering_for(request.user, offering_id, MODULE_VIEW)
        qs = Module.objects.filter(offering=offering)
        if not holds_at(request.user, "content.view", offering):
            qs = qs.filter(published=True)  # students never see unpublished modules
        items = Prefetch("items", queryset=ContentItem.objects.order_by("created_at", "id"))
        qs = qs.prefetch_related(items).order_by("order_index", "created_at", "id")
        return paginate(request, qs, ModuleSerializer)

    def post(self, request, offering_id):
        _bad_json(request)
        offering = staff_offering_for(request.user, offering_id, "content.manage", action="module.create",
                                      request=request)
        rbac.require(request.user, "content.manage", rbac.target_for(offering))
        ser = ModuleSerializer(data=request.data, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save(offering=offering)
        record("module.create", request=request, object_type="module", object_id=obj.pk)
        return Response(ModuleSerializer(obj).data, status=status.HTTP_201_CREATED)


class ModuleDetailView(APIView):
    required_permissions = {"PATCH": "content.manage", "DELETE": "content.manage"}

    def _get(self, request, pk):
        return staff_get(request.user, Module.objects.all(), "content.manage", pk=pk, request=request,
                         action=f"module.{'delete' if request.method == 'DELETE' else 'update'}", object_type="module")

    def patch(self, request, pk):
        _bad_json(request)
        obj = self._get(request, pk)
        ser = ModuleSerializer(obj, data=request.data, partial=True, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save()
        record("module.update", request=request, object_type="module", object_id=obj.pk)
        return Response(ModuleSerializer(obj).data)

    def delete(self, request, pk):
        obj = self._get(request, pk)
        if obj.items.exists():
            raise Conflict("Remove the module's content items first.")
        pk_value = obj.pk
        obj.delete()
        record("module.delete", request=request, object_type="module", object_id=pk_value)
        return Response(status=status.HTTP_204_NO_CONTENT)


# ------------------------------------------------------------------ content items
class ItemListCreateView(APIView):
    paginated = True
    required_permissions = {"GET": MODULE_VIEW, "POST": "content.manage"}

    def get(self, request, module_id):
        module = get_object_or_404(rbac.scope_filter(request.user, Module.objects.all(), MODULE_VIEW), pk=module_id)
        if not module.published and not holds_at(request.user, "content.view", module):
            raise NotFound()
        qs = ContentItem.objects.filter(module=module).order_by("created_at", "id")
        return paginate(request, qs, ContentItemSerializer)

    def post(self, request, module_id):
        _bad_json(request)
        module = staff_get(request.user, Module.objects.all(), "content.manage", pk=module_id, request=request,
                           action="content_item.create", object_type="module")
        rbac.require(request.user, "content.manage", rbac.target_for(module))
        ser = ContentItemSerializer(data=request.data, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save(module=module)
        record("content_item.create", request=request, object_type="content_item", object_id=obj.pk)
        return Response(ContentItemSerializer(obj).data, status=status.HTTP_201_CREATED)


class ItemDetailView(APIView):
    required_permissions = {"PATCH": "content.manage", "DELETE": "content.manage"}

    def _get(self, request, pk):
        return staff_get(request.user, ContentItem.objects.all(), "content.manage", pk=pk, request=request,
                         action=f"content_item.{'delete' if request.method == 'DELETE' else 'update'}",
                         object_type="content_item")

    def patch(self, request, pk):
        _bad_json(request)
        obj = self._get(request, pk)
        ser = ContentItemSerializer(obj, data=request.data, partial=True, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save()
        record("content_item.update", request=request, object_type="content_item", object_id=obj.pk)
        return Response(ContentItemSerializer(obj).data)

    def delete(self, request, pk):
        obj = self._get(request, pk)
        pk_value = obj.pk
        obj.delete()
        record("content_item.delete", request=request, object_type="content_item", object_id=pk_value)
        return Response(status=status.HTTP_204_NO_CONTENT)


# ------------------------------------------------------------------ course announcements
class AnnouncementListCreateView(APIView):
    paginated = True
    required_permissions = {"GET": ANNOUNCE_VIEW, "POST": "announcement.manage"}

    def get(self, request, offering_id):
        offering = offering_for(request.user, offering_id, ANNOUNCE_VIEW)
        qs = Announcement.objects.filter(offering=offering).select_related("author").order_by("-created_at", "id")
        return paginate(request, qs, AnnouncementSerializer)

    def post(self, request, offering_id):
        _bad_json(request)
        offering = staff_offering_for(request.user, offering_id, "announcement.manage", action="announcement.create",
                                      request=request)
        rbac.require(request.user, "announcement.manage", rbac.target_for(offering))
        ser = AnnouncementSerializer(data=request.data, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save(offering=offering, author=request.user)
        record("announcement.create", request=request, object_type="announcement", object_id=obj.pk)
        return Response(AnnouncementSerializer(obj).data, status=status.HTTP_201_CREATED)


class AnnouncementDetailView(APIView):
    required_permissions = {"PATCH": "announcement.manage", "DELETE": "announcement.manage"}

    def _get(self, request, pk):
        return staff_get(request.user, Announcement.objects.filter(offering__isnull=False).select_related("author"),
                         "announcement.manage", pk=pk, request=request, object_type="announcement",
                         action=f"announcement.{'delete' if request.method == 'DELETE' else 'update'}")

    def patch(self, request, pk):
        _bad_json(request)
        obj = self._get(request, pk)
        ser = AnnouncementSerializer(obj, data=request.data, partial=True, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save()
        record("announcement.update", request=request, object_type="announcement", object_id=obj.pk)
        return Response(AnnouncementSerializer(obj).data)

    def delete(self, request, pk):
        obj = self._get(request, pk)
        pk_value = obj.pk
        obj.delete()
        record("announcement.delete", request=request, object_type="announcement", object_id=pk_value)
        return Response(status=status.HTTP_204_NO_CONTENT)


# ------------------------------------------------------------------ forum
class ForumListCreateView(APIView):
    paginated = True
    required_permissions = {"GET": FORUM_VIEW, "POST": FORUM_POST}

    @property
    def throttle_scope(self):  # posting is throttled ("message"); reading is not
        request = getattr(self, "request", None)
        return "message" if request is not None and request.method == "POST" else None

    def get(self, request, offering_id):
        offering = offering_for(request.user, offering_id, FORUM_VIEW)
        qs = ForumPost.objects.filter(offering=offering).select_related("author").order_by("created_at", "id")
        return paginate(request, qs, ForumPostSerializer)

    def post(self, request, offering_id):
        _bad_json(request)
        offering = offering_for(request.user, offering_id, FORUM_POST)
        if not holds_at(request.user, "forum.post", offering) and offering.status != "OPEN":
            raise Conflict("This course is not open for posting.")  # students: offering must be OPEN
        ser = ForumPostSerializer(data=request.data, context={"request": request})
        ser.is_valid(raise_exception=True)
        obj = ser.save(offering=offering, author=request.user)
        record("forum.post", request=request, object_type="forum_post", object_id=obj.pk)
        return Response(ForumPostSerializer(obj).data, status=status.HTTP_201_CREATED)


class ForumDetailView(APIView):
    required_permissions = {"DELETE": FORUM_DELETE}

    def delete(self, request, pk):
        qs = rbac.scope_filter(request.user, ForumPost.objects.all(), FORUM_DELETE)
        post = get_object_or_404(qs, pk=pk)
        moderator = holds_at(request.user, "forum.moderate", post)
        if not moderator:
            is_author = post.author_id == request.user.pk
            if not (is_author and timezone.now() - post.created_at <= FORUM_AUTHOR_DELETE_WINDOW):
                # D25: a moderator who studies in this offering may not moderate classmates (audited 403).
                deny_if_student_rule(request.user, ForumPost.objects.filter(pk=post.pk), "forum.moderate",
                                     action="forum.moderate_delete", request=request, object_type="forum_post",
                                     object_id=post.pk)
                raise PermissionDenied()
        pk_value = post.pk
        post.delete()
        record("forum.moderate_delete" if moderator and post.author_id != request.user.pk else "forum.delete",
               request=request, object_type="forum_post", object_id=pk_value)
        return Response(status=status.HTTP_204_NO_CONTENT)


# ------------------------------------------------------------------ messages (SELF reads, message.send writes)
class MessageListCreateView(APIView):
    allowed_query_params = ("box",)
    paginated = True
    required_permissions = {"POST": "message.send"}
    BOXES = ("inbox", "sent")

    def get_permissions(self):
        if self.request.method == "POST":
            return [ScopedPermission()]
        return [IsActiveUser()]  # SELF: inbox/sent of request.user only

    @property
    def throttle_scope(self):
        request = getattr(self, "request", None)
        return "message" if request is not None and request.method == "POST" else None

    def get(self, request):
        box = enum_param(request, "box", self.BOXES) or "inbox"
        qs = Message.objects.filter(recipient=request.user) if box == "inbox" else Message.objects.filter(
            author=request.user)
        qs = qs.select_related("author", "recipient").order_by("-created_at", "id")
        return paginate(request, qs, MessageSerializer)

    def post(self, request):
        _bad_json(request)
        ser = MessageCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        recipient_id = ser.validated_data["recipient_id"]
        if recipient_id == request.user.pk:
            raise ValidationError({"recipient_id": ["You cannot message yourself."]})
        recipient = User.objects.filter(pk=recipient_id, status=UserStatus.ACTIVE).first()
        # Unknown, inactive and not-allowed recipients answer identically (no account oracle).
        if recipient is None or not services.can_message(request.user, recipient):
            record("message.send", request=request, object_type="message", outcome=Outcome.DENIED)
            raise PermissionDenied()
        obj = Message.objects.create(author=request.user, recipient=recipient, body_sanitised=ser.validated_data["body"])
        record("message.send", request=request, object_type="message", object_id=obj.pk)
        obj = Message.objects.select_related("author", "recipient").get(pk=obj.pk)
        return Response(MessageSerializer(obj).data, status=status.HTTP_201_CREATED)


class MessageContactsView(APIView):
    """SELF: people the caller may message by the shared-offering rule (id and name only)."""

    permission_classes = [IsActiveUser]

    def get(self, request):
        return Response({"results": ContactSerializer(services.contacts_for(request.user), many=True).data})


# ------------------------------------------------------------------ attendance
class AttendanceView(APIView):
    allowed_query_params = ("session_date",)
    paginated = True
    required_permissions = {"GET": ("attendance.view", "attendance.view_own"), "POST": "attendance.manage"}

    def get(self, request, offering_id):
        user = request.user
        # D25: scope_filter drops offerings the caller studies in, so a student who also holds a staff
        # grant over this offering takes the student path below and sees only their own rows.
        staff_scope = rbac.scope_filter(user, CourseOffering.objects.all(), "attendance.view")
        is_staff = staff_scope.filter(pk=offering_id).exists()
        if not is_staff and not Enrolment.objects.filter(user=user, offering_id=offering_id).exists():
            raise NotFound()
        qs = Attendance.objects.filter(offering_id=offering_id)
        qs = rbac.scope_filter(user, qs, ("attendance.view", "attendance.view_own"))
        raw_date = request.query_params.get("session_date")
        if raw_date:
            try:
                qs = qs.filter(session_date=datetime.date.fromisoformat(raw_date))
            except ValueError:
                raise ValidationError({"session_date": ["Use the format YYYY-MM-DD."]}) from None
        qs = qs.select_related("user").order_by("-session_date", "user__full_name", "id")
        return paginate(request, qs, AttendanceSerializer)

    def post(self, request, offering_id):
        _bad_json(request)
        offering = staff_offering_for(request.user, offering_id, "attendance.manage", action="attendance.record",
                                      request=request)
        rbac.require(request.user, "attendance.manage", rbac.target_for(offering))
        ser = AttendanceBulkSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = ser.validated_data
        wanted = {r["user_id"] for r in data["records"]}
        if services.students_enrolled(offering, wanted) != wanted:
            raise ValidationError({"records": ["Every user must be an active student of this course."]})
        if request.user.pk in wanted:  # D20: staff who are also students cannot mark themselves
            forbid_own_record(request.user, request.user.pk, action="attendance.record",
                              object_type="course_offering", object_id=offering.pk, request=request)
        rows = services.save_attendance(offering, data["session_date"], data["records"])
        record("attendance.record", request=request, object_type="course_offering", object_id=offering.pk)
        rows = Attendance.objects.filter(pk__in=[r.pk for r in rows]).select_related("user").order_by(
            "user__full_name", "id")
        return Response({"results": AttendanceSerializer(rows, many=True).data})
