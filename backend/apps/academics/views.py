"""Academics API (SPEC section 8.3). Mounted at /api/v1/academics/.

Reviewed exceptions to the default ScopedPermission (R-PERM):
* ``PublicCatalogueView``: AllowAny, OPEN offerings, public fields only.
* Reference-data reads (faculties ... courses): IsActiveUser (any signed-in user), because the
  structure is needed to pick a course; all writes go through ScopedPermission + scope checks.
"""

from __future__ import annotations

import uuid

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import exceptions, generics, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.audit.services import Outcome, record
from apps.core.pagination import DefaultPagination
from apps.rbac.permissions import IsActiveUser, ScopedPermission, ScopedQuerysetMixin
from apps.rbac.services import UNIVERSITY, ScopeTarget, invalidate_cache, require, scope_filter, target_for

from . import services
from .models import (Course, CourseOffering, Department, Enrolment, EnrolmentStatus, Faculty, OfferingStatus,
                     Programme, RoleInCourse, Term)
from .serializers import (CourseSerializer, DepartmentSerializer, EnrolmentCreateSerializer, EnrolmentSerializer,
                          EnrolmentUpdateSerializer, FacultySerializer, InstructorAssignSerializer,
                          InstructorSerializer, MyEnrolmentSerializer, OfferingSerializer,
                          ProgrammeSerializer, PublicCatalogueSerializer, TermSerializer)

UUID_RE = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


# --------------------------------------------------------------------------- helpers
def uuid_param(request, name: str):
    value = request.query_params.get(name)
    if value in (None, ""):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        raise exceptions.ValidationError({name: ["Must be a valid UUID."]}) from None


def choice_param(request, name: str, choices) -> str | None:
    value = request.query_params.get(name)
    if value in (None, ""):
        return None
    if value not in {c.value for c in choices}:
        raise exceptions.ValidationError({name: ["Not a valid choice."]})
    return value


def require_at(request, perm: str, target: ScopeTarget) -> None:
    """Create-time scope check; a refusal is audited (the permission class cannot see it)."""
    try:
        require(request.user, perm, target)
    except DjangoPermissionDenied:
        record("authz.denied.scope", request=request, object_type=perm, outcome=Outcome.DENIED)
        raise exceptions.PermissionDenied() from None


def scoped_parent_offering(request, offering_id, perms):
    """Offering the caller may reach with ``perms``; out of scope -> 404 (R-SCOPE, R-PARENT)."""
    qs = scope_filter(request.user, CourseOffering.objects.select_related("course", "term"), perms)
    return get_object_or_404(qs, pk=offering_id)


# --------------------------------------------------------------------------- reference data
class ReferenceViewSet(viewsets.ModelViewSet):
    """Reads: any signed-in user. Writes: ``manage_permission`` at the parent's scope. No DELETE/PUT."""

    http_method_names = ["get", "post", "patch", "head", "options"]
    manage_permission: str = ""
    audit_prefix: str = ""
    object_type: str = ""
    lookup_value_regex = UUID_RE

    def get_permissions(self):
        if self.action in ("list", "retrieve"):
            return [IsActiveUser()]
        return [ScopedPermission()]

    @property
    def required_permissions(self):
        return {"create": self.manage_permission, "partial_update": self.manage_permission,
                "make_current": self.manage_permission}

    def get_queryset(self):
        qs = super().get_queryset()
        if self.action in ("list", "retrieve"):
            return self.filter_reads(qs)
        return scope_filter(self.request.user, qs, self.manage_permission)

    def filter_reads(self, qs):
        return qs

    def create_target(self, validated: dict) -> ScopeTarget:
        return UNIVERSITY

    def perform_create(self, serializer):
        require_at(self.request, self.manage_permission, self.create_target(serializer.validated_data))
        obj = serializer.save()
        record(f"{self.audit_prefix}.create", request=self.request, object_type=self.object_type, object_id=obj.pk)

    def perform_update(self, serializer):
        obj = serializer.save()
        record(f"{self.audit_prefix}.update", request=self.request, object_type=self.object_type, object_id=obj.pk)


class FacultyViewSet(ReferenceViewSet):
    serializer_class = FacultySerializer
    queryset = Faculty.objects.order_by("name")
    manage_permission = "faculty.manage"
    audit_prefix = "faculty"
    object_type = "faculty"


class DepartmentViewSet(ReferenceViewSet):
    allowed_query_params = ("faculty",)
    serializer_class = DepartmentSerializer
    queryset = Department.objects.select_related("faculty").order_by("name", "id")
    manage_permission = "department.manage"
    audit_prefix = "department"
    object_type = "department"

    def filter_reads(self, qs):
        faculty = uuid_param(self.request, "faculty")
        return qs.filter(faculty_id=faculty) if faculty else qs

    def create_target(self, validated):
        return ScopeTarget(faculty_id=validated["faculty"].pk)


class ProgrammeViewSet(ReferenceViewSet):
    allowed_query_params = ("department",)
    serializer_class = ProgrammeSerializer
    queryset = Programme.objects.select_related("department").order_by("name", "id")
    manage_permission = "programme.manage"
    audit_prefix = "programme"
    object_type = "programme"

    def filter_reads(self, qs):
        department = uuid_param(self.request, "department")
        return qs.filter(department_id=department) if department else qs

    def create_target(self, validated):
        dept = validated["department"]
        return ScopeTarget(faculty_id=dept.faculty_id, department_id=dept.pk)


class CourseViewSet(ReferenceViewSet):
    allowed_query_params = ("department",)
    serializer_class = CourseSerializer
    queryset = Course.objects.select_related("department").order_by("code")
    manage_permission = "course.manage"
    audit_prefix = "course"
    object_type = "course"

    def filter_reads(self, qs):
        department = uuid_param(self.request, "department")
        return qs.filter(department_id=department) if department else qs

    def create_target(self, validated):
        dept = validated["department"]
        return ScopeTarget(faculty_id=dept.faculty_id, department_id=dept.pk)


class TermViewSet(ReferenceViewSet):
    serializer_class = TermSerializer
    queryset = Term.objects.order_by("-start_date", "id")
    manage_permission = "term.manage"
    audit_prefix = "term"
    object_type = "term"

    @action(detail=True, methods=["post"], url_path="make-current")
    def make_current(self, request, pk=None):
        term = self.get_object()
        with transaction.atomic():
            for other in Term.objects.select_for_update().filter(is_current=True).exclude(pk=term.pk):
                other.is_current = False
                other.save(update_fields=["is_current", "updated_at"])
            if not term.is_current:
                term.is_current = True
                term.save(update_fields=["is_current", "updated_at"])
        record("term.make_current", request=request, object_type="term", object_id=term.pk)
        return Response(self.get_serializer(term).data)


# --------------------------------------------------------------------------- offerings
class OfferingViewSet(ScopedQuerysetMixin, viewsets.ModelViewSet):
    allowed_query_params = ("term", "course", "status",)
    serializer_class = OfferingSerializer
    queryset = CourseOffering.objects.select_related("course__department", "term").order_by(
        "-term__start_date", "course__code", "section", "id")
    http_method_names = ["get", "post", "patch", "head", "options"]
    lookup_value_regex = UUID_RE
    required_permissions = {
        "list": ("offering.view", "offering.manage"),
        "retrieve": ("offering.view", "offering.manage"),
        "create": "offering.manage",
        "partial_update": "offering.manage",
    }

    def get_queryset(self):
        qs = super().get_queryset()
        if self.action == "list":
            term, course = uuid_param(self.request, "term"), uuid_param(self.request, "course")
            status_value = choice_param(self.request, "status", OfferingStatus)
            if term:
                qs = qs.filter(term_id=term)
            if course:
                qs = qs.filter(course_id=course)
            if status_value:
                qs = qs.filter(status=status_value)
        return qs

    def perform_create(self, serializer):
        course = serializer.validated_data["course"]
        require_at(self.request, "offering.manage",
                   ScopeTarget(faculty_id=course.department.faculty_id, department_id=course.department_id))
        # new offerings always start as DRAFT; status moves through the lifecycle rule below
        if serializer.validated_data.get("status", OfferingStatus.DRAFT) != OfferingStatus.DRAFT:
            raise exceptions.ValidationError({"status": ["New offerings start as DRAFT."]})
        obj = serializer.save(status=OfferingStatus.DRAFT)
        record("offering.create", request=self.request, object_type="course_offering", object_id=obj.pk)

    def perform_update(self, serializer):
        with transaction.atomic():
            # Lock the row and validate against the committed status, so two concurrent PATCHes
            # cannot both pass the lifecycle check (e.g. OPEN->CLOSED and OPEN->CLOSED->ARCHIVED races).
            locked = CourseOffering.objects.select_for_update().get(pk=serializer.instance.pk)
            old_status = locked.status
            serializer.instance.status = old_status
            new_status = serializer.validated_data.get("status", old_status)
            services.check_status_transition(old_status, new_status)
            obj = serializer.save()
        record("offering.update", request=self.request, object_type="course_offering", object_id=obj.pk)
        if new_status != old_status:
            record("offering.status", request=self.request, object_type="course_offering", object_id=obj.pk)


# --------------------------------------------------------------------------- enrolments
class OfferingEnrolmentsView(APIView):
    paginated = True
    allowed_query_params = ("status", "role",)
    required_permissions = {"GET": "enrolment.view", "POST": "enrolment.manage"}

    def get(self, request, offering_id):
        offering = scoped_parent_offering(request, offering_id, "enrolment.view")
        roster = scope_filter(
            request.user,
            Enrolment.objects.filter(offering=offering).select_related("user").order_by(
                "role_in_course", "user__full_name", "id"),
            "enrolment.view",
        )
        status_value = choice_param(request, "status", EnrolmentStatus)
        role_value = choice_param(request, "role", RoleInCourse)
        if status_value:
            roster = roster.filter(status=status_value)
        if role_value:
            roster = roster.filter(role_in_course=role_value)
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(roster, request, view=self)
        return paginator.get_paginated_response(EnrolmentSerializer(page, many=True).data)

    def post(self, request, offering_id):
        offering = scoped_parent_offering(request, offering_id, "enrolment.manage")
        require_at(request, "enrolment.manage", target_for(offering))
        body = EnrolmentCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        enrolment, created = services.enrol_student(offering=offering, user_id=body.validated_data["user_id"])
        if enrolment.user_id == request.user.pk:  # the service invalidated a fresh instance, not ours
            invalidate_cache(request.user)
        record("enrolment.create" if created else "enrolment.reactivate", request=request,
               object_type="enrolment", object_id=enrolment.pk)
        enrolment = Enrolment.objects.select_related("user").get(pk=enrolment.pk)
        return Response(EnrolmentSerializer(enrolment).data,
                        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


class EnrolmentDetailView(APIView):
    required_permissions = {"PATCH": "enrolment.manage"}

    def patch(self, request, pk):
        qs = scope_filter(request.user, Enrolment.objects.select_related("user", "offering"), "enrolment.manage")
        enrolment = get_object_or_404(qs, pk=pk)
        body = EnrolmentUpdateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        with transaction.atomic():
            enrolment = services.change_enrolment_status(enrolment, body.validated_data["status"])
        if enrolment.user_id == request.user.pk:
            invalidate_cache(request.user)
        record("enrolment.update", request=request, object_type="enrolment", object_id=enrolment.pk)
        return Response(EnrolmentSerializer(enrolment).data)


class MyEnrolmentsView(ScopedQuerysetMixin, generics.ListAPIView):
    serializer_class = MyEnrolmentSerializer
    queryset = Enrolment.objects.select_related("offering__course", "offering__term").order_by(
        "-offering__term__start_date", "offering__course__code", "id")
    required_permissions = {"GET": "enrolment.view_own"}

    def get_queryset(self):
        return super().get_queryset().filter(user_id=self.request.user.pk)  # scope + explicit owner


# --------------------------------------------------------------------------- instructors
def _instructor_rows(offering):
    return [{"grant_id": g.pk, "user_id": g.user_id, "full_name": g.user.full_name, "valid_to": g.valid_to}
            for g in services.list_instructor_grants(offering)]


class OfferingInstructorsView(APIView):
    paginated = True
    required_permissions = {"GET": ("instructor.assign", "offering.view"),
                            "POST": ("instructor.assign", "offering.manage")}

    def get(self, request, offering_id):
        offering = scoped_parent_offering(request, offering_id, self.required_permissions["GET"])
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(_instructor_rows(offering), request, view=self)
        return paginator.get_paginated_response(InstructorSerializer(page, many=True).data)

    def post(self, request, offering_id):
        offering = scoped_parent_offering(request, offering_id, self.required_permissions["POST"])
        body = InstructorAssignSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        grant, _ = services.assign_instructor(offering=offering, user_id=body.validated_data["user_id"],
                                              assigned_by=request.user)
        record("instructor.assign", request=request, object_type="course_offering", object_id=offering.pk)
        row = next(r for r in _instructor_rows(offering) if r["grant_id"] == grant.pk)
        return Response(InstructorSerializer(row).data, status=status.HTTP_201_CREATED)


class OfferingInstructorDetailView(APIView):
    required_permissions = {"DELETE": ("instructor.assign", "offering.manage")}

    def delete(self, request, offering_id, user_id):
        offering = scoped_parent_offering(request, offering_id, self.required_permissions["DELETE"])
        services.unassign_instructor(offering=offering, user_id=user_id, revoked_by=request.user)
        record("instructor.unassign", request=request, object_type="course_offering", object_id=offering.pk)
        return Response(status=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- public catalogue
class PublicCatalogueView(generics.ListAPIView):
    """PUBLIC: OPEN offerings, public fields only. No personal data."""

    permission_classes = [AllowAny]
    serializer_class = PublicCatalogueSerializer
    queryset = CourseOffering.objects.filter(status=OfferingStatus.OPEN).select_related(
        "course__department", "term").order_by("course__code", "section", "id")
