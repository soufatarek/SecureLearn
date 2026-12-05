"""records API (WP6). See docs/SPEC.md section 8.6."""

from __future__ import annotations

import logging

from django.conf import settings
from django.http import HttpResponse
from rest_framework.exceptions import NotFound
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.academics.models import CourseOffering
from apps.accounts.models import User
from apps.assessment.models import Grade, GradeStatus
from apps.audit.services import record
from apps.core.pagination import DefaultPagination
from apps.rbac.services import UNIVERSITY, has_permission, scope_filter

from . import services
from .serializers import ExportRequestSerializer

security_logger = logging.getLogger("securelearn.security")


def _subject_enrolments(request, user_id, perm: str):
    """Enrolments of ``user_id`` the requester may see via ``perm``; 404 when nothing is in scope
    (never reveals whether an out-of-scope user exists)."""
    subject = User.objects.filter(pk=user_id).first()
    if subject is None:
        raise NotFound()
    enrolments = scope_filter(request.user, services.student_enrolments(subject.pk), perm)
    if not enrolments.exists() and not has_permission(request.user, perm, UNIVERSITY):
        raise NotFound()
    return subject, enrolments


class MyTranscriptView(APIView):
    required_permissions = {"GET": "transcript.view_own"}

    def get(self, request):
        enrolments = scope_filter(request.user, services.student_enrolments(request.user.pk),
                                  "transcript.view_own")
        return Response(services.build_transcript(request.user, enrolments))


class MyProgressView(APIView):
    """Student dashboard: own progress per course."""

    required_permissions = {"GET": "transcript.view_own"}

    def get(self, request):
        return Response({"results": services.build_student_progress(request.user)})


class TranscriptView(APIView):
    required_permissions = {"GET": "transcript.view"}

    def get(self, request, user_id):
        subject, enrolments = _subject_enrolments(request, user_id, "transcript.view")
        data = services.build_transcript(subject, enrolments)
        record("transcript.view", request=request, object_type="user", object_id=subject.pk)  # disclosure log
        return Response(data)


class MyCertificatesView(APIView):
    required_permissions = {"GET": "certificate.view_own"}

    def get(self, request):
        enrolments = scope_filter(request.user, services.student_enrolments(request.user.pk),
                                  "certificate.view_own")
        return Response({"results": services.build_certificates(request.user, enrolments)})


class CertificatesView(APIView):
    required_permissions = {"GET": "certificate.view"}

    def get(self, request, user_id):
        subject, enrolments = _subject_enrolments(request, user_id, "certificate.view")
        data = services.build_certificates(subject, enrolments)
        record("certificate.view", request=request, object_type="user", object_id=subject.pk)
        return Response({"results": data})


def _scoped_offerings(user, perm: str):
    return scope_filter(
        user, CourseOffering.objects.select_related("course__department", "term"), perm
    ).order_by("-term__start_date", "course__code", "section", "id")


class ProgressReportView(APIView):
    paginated = True
    required_permissions = {"GET": "report.view"}

    def get(self, request):
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(_scoped_offerings(request.user, "report.view"), request, view=self)
        return paginator.get_paginated_response(services.offering_stats(request.user, list(page)))


class ReportExportView(APIView):
    required_permissions = {"POST": "report.export"}
    throttle_scope = "export"

    def post(self, request):
        body = ExportRequestSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        report = body.validated_data["report"]
        offerings = _scoped_offerings(request.user, "report.export")
        offering_id = body.validated_data.get("offering_id")
        if offering_id:
            offerings = offerings.filter(pk=offering_id)
            if not offerings.exists():
                raise NotFound()

        if report == "progress":
            stats = services.offering_stats(request.user, list(offerings))
            header = ["course_code", "course_title", "term", "section", "enrolled", "submission_rate",
                      "mean_grade", "attendance_rate"]
            rows = ([s["course_code"], s["course_title"], s["term"], s["section"], s["enrolled"],
                     s["submission_rate"], s["mean_grade"], s["attendance_rate"]] for s in stats)
        else:
            grades = (
                scope_filter(request.user, Grade.objects.all(), "report.export")
                .filter(status=GradeStatus.PUBLISHED, enrolment__offering__in=offerings)
                .select_related("enrolment__user", "enrolment__offering__course", "enrolment__offering__term")
                .order_by("enrolment__offering_id", "enrolment__user_id", "assessment_type", "id")
            )
            header = ["course_code", "section", "term", "student_id", "student_name", "assessment_type",
                      "assessment_id", "score", "status"]
            rows = ([g.enrolment.offering.course.code, g.enrolment.offering.section, g.enrolment.offering.term.name,
                     g.enrolment.user_id, g.enrolment.user.full_name, g.assessment_type, g.assessment_id,
                     f"{g.score:.2f}", g.status] for g in grades.iterator(chunk_size=500))

        content, row_count = services.to_csv(header, rows)
        record("report.export", request=request, object_type=f"report.{report}", object_id=row_count)
        if row_count > settings.EXPORT_MASS_ROW_THRESHOLD:
            security_logger.warning("mass export", extra={"event": "export.mass", "report": report,
                                                           "row_count": row_count})
        filename = f"{report}-report.csv"
        if body.validated_data["inline"]:
            return Response({"filename": filename, "row_count": row_count, "csv": content})
        response = HttpResponse(content, content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response
