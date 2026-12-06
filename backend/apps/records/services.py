"""Read-side services for transcripts, certificates, dashboards and exports (WP6).

Everything here is read-only. Callers pass querysets that were already narrowed with
``rbac.services.scope_filter`` (R-SCOPE); the helpers never widen them.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
from collections import defaultdict
from decimal import Decimal

from django.conf import settings
from django.db.models import Avg, Count, F, Q

from apps.academics.models import Enrolment, EnrolmentStatus, RoleInCourse
from apps.assessment.models import AssessmentType, Assignment, Grade, GradeStatus, Submission
from apps.delivery.models import Attendance
from apps.rbac.services import ScopeTarget, has_permission

MIN_COHORT = 5  # aggregates for smaller cohorts are hidden (re-identification risk)
CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
STUDENT_STATUSES = (EnrolmentStatus.ACTIVE, EnrolmentStatus.COMPLETED)
ATTENDED = ("PRESENT", "LATE")


# --------------------------------------------------------------------------- transcripts
def student_enrolments(user_id):
    """Base queryset: a user's student enrolments that count towards a transcript."""
    return Enrolment.objects.filter(user_id=user_id, role_in_course=RoleInCourse.STUDENT,
                                    status__in=STUDENT_STATUSES)


def published_final_grades(enrolments):
    """PUBLISHED FINAL grades (never drafts) for the given enrolment queryset."""
    return (
        Grade.objects.filter(enrolment__in=enrolments, assessment_type=AssessmentType.FINAL,
                             status=GradeStatus.PUBLISHED, assessment_id=F("enrolment__offering_id"))
        .select_related("enrolment__offering__course", "enrolment__offering__term")
        .order_by("enrolment__offering__term__start_date", "enrolment__offering__course__code", "id")
    )


def build_transcript(subject, enrolments) -> dict:
    rows = []
    credits_passed = 0
    for grade in published_final_grades(enrolments):
        offering = grade.enrolment.offering
        passed = grade.score >= settings.PASS_MARK
        if passed:
            credits_passed += offering.course.credits
        rows.append({
            "course_code": offering.course.code,
            "course_title": offering.course.title,
            "credits": offering.course.credits,
            "term": offering.term.name,
            "section": offering.section,
            "enrolment_status": grade.enrolment.status,
            "score": f"{grade.score:.2f}",
            "passed": passed,
        })
    return {
        "student": {"id": str(subject.pk), "full_name": subject.full_name},
        "pass_mark": settings.PASS_MARK,
        "rows": rows,
        "credits_passed": credits_passed,
        # transcripts are read-only for everyone; "graduated" = no ACTIVE enrolment left
        "read_only": not enrolments.filter(status=EnrolmentStatus.ACTIVE).exists(),
    }


# --------------------------------------------------------------------------- certificates
def verification_code(enrolment_id) -> str:
    digest = hmac.new(settings.SECRET_KEY.encode("utf-8"), str(enrolment_id).encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:16]


def build_certificates(subject, enrolments) -> list[dict]:
    completed = enrolments.filter(status=EnrolmentStatus.COMPLETED)
    return [
        {
            "course": {"code": g.enrolment.offering.course.code, "title": g.enrolment.offering.course.title},
            "term": g.enrolment.offering.term.name,
            "issued_to": subject.full_name,
            "verification_code": verification_code(g.enrolment_id),
        }
        for g in published_final_grades(completed)
        if g.score >= settings.PASS_MARK
    ]


# --------------------------------------------------------------------------- student progress
def build_student_progress(user) -> list[dict]:
    items = []
    enrolments = student_enrolments(user.pk).select_related("offering__course", "offering__term").order_by(
        "offering__term__start_date", "offering__course__code")
    finals = {g.enrolment_id: g for g in published_final_grades(student_enrolments(user.pk))}
    enrolments = list(enrolments)
    ids = [e.offering_id for e in enrolments]
    # One grouped query per measure instead of three per enrolment (N+1, k6 endpoint /records/my/progress/).
    # order_by() drops the models' default ordering, which would otherwise be added to the GROUP BY.
    totals = dict(Assignment.objects.filter(offering_id__in=ids).order_by()
                  .values_list("offering_id").annotate(n=Count("id")))
    submitted_by = dict(Submission.objects.filter(student_id=user.pk, assignment__offering_id__in=ids).order_by()
                        .values_list("assignment__offering_id").annotate(n=Count("id")))
    attendance = {row["offering_id"]: row for row in
                  Attendance.objects.filter(offering_id__in=ids, user_id=user.pk).order_by().values("offering_id")
                  .annotate(total=Count("id"), attended=Count("id", filter=Q(status__in=ATTENDED)))}
    for e in enrolments:
        total = totals.get(e.offering_id, 0)
        submitted = submitted_by.get(e.offering_id, 0)
        att = attendance.get(e.offering_id, {"total": 0, "attended": 0})
        final = finals.get(e.id)
        items.append({
            "offering_id": str(e.offering_id),
            "course_code": e.offering.course.code,
            "course_title": e.offering.course.title,
            "term": e.offering.term.name,
            "status": e.status,
            "assignments_total": total,
            "assignments_submitted": submitted,
            "attendance_rate": round(att["attended"] / att["total"], 3) if att["total"] else None,
            "final_score": f"{final.score:.2f}" if final else None,
        })
    return items


# --------------------------------------------------------------------------- cohort dashboards
def _rate(numerator: int, denominator: int):
    return round(min(numerator / denominator, 1.0), 3) if denominator else None


def offering_stats(user, offerings) -> list[dict]:
    """Aggregates per offering. ``offerings`` is a list of CourseOffering objects already in
    the user's scope, with course__department and term preloaded. Cohorts below MIN_COHORT get
    ``suppressed=True`` and no rates or means. Submission rates need submission.view at the
    offering (Postgres RLS hides other people's submissions anyway)."""
    ids = [o.pk for o in offerings]
    enrolled = dict(Enrolment.objects.filter(offering_id__in=ids, role_in_course=RoleInCourse.STUDENT,
                                             status__in=STUDENT_STATUSES)
                    .values_list("offering_id").annotate(n=Count("id")))
    assignments = dict(Assignment.objects.filter(offering_id__in=ids)
                       .values_list("offering_id").annotate(n=Count("id")))
    submissions = dict(Submission.objects.filter(assignment__offering_id__in=ids)
                       .values_list("assignment__offering_id").annotate(n=Count("id")))
    means = dict(Grade.objects.filter(enrolment__offering_id__in=ids, status=GradeStatus.PUBLISHED)
                 .values_list("enrolment__offering_id").annotate(m=Avg("score")))
    attendance: dict = defaultdict(lambda: (0, 0))
    for off_id, total, attended in (
        Attendance.objects.filter(offering_id__in=ids).values_list("offering_id")
        .annotate(total=Count("id"), attended=Count("id", filter=Q(status__in=ATTENDED)))
    ):
        attendance[off_id] = (total, attended)

    out = []
    for o in offerings:
        n = enrolled.get(o.pk, 0)
        suppressed = n < MIN_COHORT
        item = {
            "offering_id": str(o.pk),
            "course_code": o.course.code,
            "course_title": o.course.title,
            "term": o.term.name,
            "section": o.section,
            "enrolled": n,
            "suppressed": suppressed,
            "submission_rate": None,
            "mean_grade": None,
            "attendance_rate": None,
        }
        if not suppressed:
            target = ScopeTarget(o.course.department.faculty_id, o.course.department_id, o.pk)
            if has_permission(user, "submission.view", target):
                item["submission_rate"] = _rate(submissions.get(o.pk, 0), n * assignments.get(o.pk, 0))
            mean = means.get(o.pk)
            if mean is not None:
                item["mean_grade"] = str(Decimal(mean).quantize(Decimal("0.01")))
            total, attended = attendance[o.pk]
            item["attendance_rate"] = _rate(attended, total)
        out.append(item)
    return out


# --------------------------------------------------------------------------- CSV
def neutralise_cell(value) -> str:
    """CSV/formula injection defence: prefix a quote to cells a spreadsheet would evaluate."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(CSV_DANGEROUS_PREFIXES) else text


def to_csv(header: list[str], rows) -> tuple[str, int]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(header)
    count = 0
    for row in rows:
        writer.writerow([neutralise_cell(c) for c in row])
        count += 1
    return buffer.getvalue(), count
