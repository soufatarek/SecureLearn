"""Privacy services (WP6): consents, DSR workflow, anonymisation and own-data export.

Erasure never hard-deletes academic records (legal retention, SPEC 8.7): the user row is
anonymised in place so every foreign key stays valid. Encrypted profile fields are decrypted
only for the subject's own export and are never logged.
"""

from __future__ import annotations

import datetime
import logging
import uuid

from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, Max, Q
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied

from apps.academics.models import (CourseOffering, Department, Enrolment, EnrolmentStatus, Faculty,
                                   RoleInCourse, Term)
from apps.accounts.models import Consent, MfaFactor, MfaRecoveryCode, RefreshToken, RevokeReason, User, UserProfile, UserSession, UserStatus
from apps.accounts.services.sessions import revoke_user_sessions
from apps.assessment.models import Grade, GradeChangeRequest, GradeStatus, QuizAttempt, Submission, SubmissionFile
from apps.audit.services import Outcome, record
from apps.core.db import GUC_NAME, rls_user, set_rls_user
from apps.core.exceptions import Conflict
from apps.delivery.models import Message
from apps.rbac.models import UserRole
from apps.rbac.services import revoke_grant
from apps.records.models import IssuedTranscript

from .models import DataSubjectRequest, DsrStatus, DsrType

logger = logging.getLogger("securelearn.privacy")

MAX_OPEN_DSR = 3
OPEN_STATUSES = (DsrStatus.OPEN, DsrStatus.IN_PROGRESS)
TERMINAL_STATUSES = (DsrStatus.COMPLETED, DsrStatus.REJECTED)


# --------------------------------------------------------------------------- consents
def grant_consent(user, purpose: str) -> Consent:
    if Consent.objects.filter(user=user, purpose=purpose, withdrawn_at__isnull=True).exists():
        raise Conflict("Consent for this purpose is already granted.")
    return Consent.objects.create(user=user, purpose=purpose, granted_at=timezone.now())


def withdraw_consent(user, purpose: str) -> Consent | None:
    consent = Consent.objects.filter(user=user, purpose=purpose, withdrawn_at__isnull=True).first()
    if consent is not None:
        consent.withdrawn_at = max(timezone.now(), consent.granted_at)
        consent.save(update_fields=["withdrawn_at", "updated_at"])
    return consent


# --------------------------------------------------------------------------- DSR workflow
def open_request(user, *, type: str, details: str) -> DataSubjectRequest:
    if DataSubjectRequest.objects.filter(user=user, status__in=OPEN_STATUSES).count() >= MAX_OPEN_DSR:
        raise Conflict(f"You already have {MAX_OPEN_DSR} open requests.")
    return DataSubjectRequest.objects.create(user=user, type=type, details=details)


def _redact_file_names(user: User) -> None:
    """submission_files has owner-only UPDATE under Postgres RLS, so the update runs as the erased student and
    the caller's own RLS user (the DPO handling the request, or nobody for the retention task) is restored."""
    previous = ""
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:  # nosemgrep -- reads the RLS GUC, fixed SQL
            cursor.execute("SELECT current_setting(%s, true)", [GUC_NAME])  # nosemgrep -- fixed SQL, bound parameter
            previous = cursor.fetchone()[0] or ""
    with rls_user(user.pk):
        SubmissionFile.objects.filter(student=user).update(original_filename="redacted")
    set_rls_user(previous or None)


def anonymise_user(user: User) -> None:
    """Irreversibly strip identity from ``user`` while keeping the row (FKs, retention)."""
    UserProfile.objects.filter(user=user).delete()
    MfaFactor.objects.filter(user=user).delete()
    MfaRecoveryCode.objects.filter(user=user).delete()
    now = timezone.now()
    # Signed transcripts (WP4, D36): verification must answer `valid: false` from now on, so every issued row is
    # revoked. The payload and signature are KEPT: a transcript is a signed academic record, retained under the
    # same legal basis as the grades behind it (the student's name inside it is the record's content).
    IssuedTranscript.objects.filter(student=user, revoked_at__isnull=True).update(revoked_at=now)
    Consent.objects.filter(user=user, withdrawn_at__isnull=True).update(withdrawn_at=now)
    for grant in UserRole.objects.filter(user=user, valid_to__isnull=True) | UserRole.objects.filter(
        user=user, valid_to__gt=now
    ):
        revoke_grant(grant, revoked_by=None)  # system action, audited by revoke_grant
    user.email = f"deleted+{uuid.uuid4()}@invalid"
    user.full_name = "Deleted user"
    user.status = UserStatus.DELETED
    user.mfa_enabled = False
    user.set_unusable_password()
    user.save()
    revoke_user_sessions(user, reason=RevokeReason.ERASURE)
    # Network and browser fingerprints of the person are personal data: drop them from the kept rows.
    UserSession.objects.filter(user=user).update(ip=None, ua_family="", device_hash="")
    # Coursework files (WP2): the client's file name is personal data and is redacted. The file content, its
    # hash and the scan result are kept as an academic record, on the same legal basis as typed submissions.
    _redact_file_names(user)


def _is_last_sysadmin(user: User) -> bool:
    now = timezone.now()
    active = (UserRole.objects.filter(role__code="SYSADMIN", user__status=UserStatus.ACTIVE, valid_from__lte=now)
              .filter(Q(valid_to__isnull=True) | Q(valid_to__gt=now)).values_list("user_id", flat=True).distinct())
    ids = set(active)
    return user.pk in ids and len(ids) <= 1


@transaction.atomic
def process_request(dsr: DataSubjectRequest, *, handler, status: str, note: str = "",
                    request=None) -> DataSubjectRequest:
    if dsr.user_id == handler.pk:
        raise PermissionDenied("Separation of duties: you cannot process your own request.")
    if dsr.status in TERMINAL_STATUSES:
        raise Conflict("This request is already closed.")
    if status == dsr.status:
        raise Conflict("The request already has this status.")
    if dsr.type == DsrType.ERASURE and status == DsrStatus.COMPLETED and _is_last_sysadmin(dsr.user):
        raise Conflict("The last active SYSADMIN cannot be erased; grant another administrator first.")
    dsr.status = status
    dsr.handled_by = handler
    if note:
        dsr.handler_note = note
    if status in TERMINAL_STATUSES:
        dsr.completed_at = timezone.now()
    dsr.save()
    record("dsr.process", request=request, actor=handler, object_type="data_subject_request", object_id=dsr.pk)
    if dsr.type == DsrType.ERASURE and status == DsrStatus.COMPLETED:
        anonymise_user(dsr.user)
        record("user.erase", request=request, actor=handler, object_type="user", object_id=dsr.user_id)
    return dsr


# --------------------------------------------------------------------------- retention (SPEC 8.7)
MIN_RETENTION_YEARS = 6  # legal floor (Milestone 1: anonymised 6 years after graduation)


class RetentionAborted(RuntimeError):
    """The run touched nobody: cap exceeded or clock/data sanity check failed (audited as ERROR)."""


def _years_before(day: datetime.date, years: int) -> datetime.date:
    try:
        return day.replace(year=day.year - years)
    except ValueError:  # 29 February
        return day.replace(year=day.year - years, day=28)


def _cutoff(years: int | None) -> tuple[int, datetime.date]:
    years = settings.RETENTION_YEARS if years is None else years
    if years < MIN_RETENTION_YEARS:
        raise ValueError(f"RETENTION_YEARS must be at least {MIN_RETENTION_YEARS}.")
    return years, _years_before(timezone.localdate(), years)


def _graduates(cutoff: datetime.date):
    """Graduated: only STUDENT enrolments, none ACTIVE, >=1 COMPLETED, last term end < cutoff; no staff/office/DSR."""
    cutoff_dt = timezone.make_aware(datetime.datetime.combine(cutoff, datetime.time.min))
    staff = (UserRole.objects.exclude(role__code="STUDENT")  # any non-STUDENT grant inside the window
             .filter(Q(valid_to__isnull=True) | Q(valid_to__gte=cutoff_dt)).values("user_id"))
    open_dsr = DataSubjectRequest.objects.filter(status__in=OPEN_STATUSES).values("user_id")
    deans = Faculty.objects.filter(dean_user__isnull=False).values("dean_user_id")
    heads = Department.objects.filter(head_user__isnull=False).values("head_user_id")
    coordinators = (CourseOffering.objects.filter(coordinator__isnull=False, term__end_date__gte=cutoff)
                    .values("coordinator_id"))
    return (User.objects.exclude(status=UserStatus.DELETED)
            .annotate(last_term_end=Max("enrolments__offering__term__end_date"),
                      completed=Count("enrolments", filter=Q(enrolments__status=EnrolmentStatus.COMPLETED)),
                      blocking=Count("enrolments", filter=Q(enrolments__status=EnrolmentStatus.ACTIVE)
                                     | Q(enrolments__role_in_course=RoleInCourse.INSTRUCTOR)))
            .filter(completed__gt=0, blocking=0, last_term_end__lt=cutoff)
            .exclude(pk__in=staff).exclude(pk__in=open_dsr).exclude(pk__in=deans).exclude(pk__in=heads)
            .exclude(pk__in=coordinators))


def retention_candidates(years: int | None = None):
    """ACTIVE graduates only: SUSPENDED/LOCKED accounts are held (legal hold stand-in)."""
    return _graduates(_cutoff(years)[1]).filter(status=UserStatus.ACTIVE)


def retention_report(years: int | None = None, max_per_run: int | None = None) -> dict:
    years, cutoff = _cutoff(years)
    graduates = _graduates(cutoff)
    return {"years": years, "cutoff": cutoff.isoformat(),
            "now_utc": timezone.now().astimezone(datetime.timezone.utc).isoformat(timespec="seconds"),
            "cap": settings.RETENTION_MAX_PER_RUN if max_per_run is None else max_per_run,
            "eligible": graduates.filter(status=UserStatus.ACTIVE).count(),
            "held": graduates.exclude(status=UserStatus.ACTIVE).count()}


def _abort(reason: str):
    record("privacy.retention.aborted", actor_role="SYSTEM", object_type="retention", outcome=Outcome.ERROR)
    raise RetentionAborted(reason)


def apply_retention(years: int | None = None, max_per_run: int | None = None) -> int:
    """Anonymise every retention candidate (identity removed, academic records kept); returns the count."""
    years, cutoff = _cutoff(years)
    cap = settings.RETENTION_MAX_PER_RUN if max_per_run is None else max_per_run
    # Refresh-token rows are only needed while their family can still be used (plus a day for forensics).
    pruned = RefreshToken.objects.filter(
        session__expires_at__lt=timezone.now() - datetime.timedelta(days=1)).delete()[0]
    if pruned:
        logger.info("retention pruned expired refresh tokens", extra={"count": pruned})
    if not Term.objects.filter(end_date__gte=_years_before(timezone.localdate(), 1)).exists():
        _abort("No term ended within the last year: clock or data problem, nothing anonymised.")
    ids = list(_graduates(cutoff).filter(status=UserStatus.ACTIVE).values_list("pk", flat=True))
    if len(ids) > cap:
        _abort(f"{len(ids)} candidates exceed RETENTION_MAX_PER_RUN={cap}; nothing anonymised.")
    done = 0
    for pk in ids:
        with transaction.atomic():
            user = User.objects.select_for_update(no_key=True).filter(pk=pk).first()
            # re-check under the row lock: a DSR, grant or status change may have happened since the selection
            if (user is None or _is_last_sysadmin(user)
                    or not _graduates(cutoff).filter(pk=pk, status=UserStatus.ACTIVE).exists()):
                continue
            anonymise_user(user)
            record("privacy.retention.anonymise", actor_role="SYSTEM", object_type="user", object_id=pk)
            done += 1
    return done


# --------------------------------------------------------------------------- own-data export
def build_export(user: User) -> dict:
    """Everything we hold about ``user`` (SELF only; the caller passes request.user)."""
    profile = UserProfile.objects.filter(user=user).first()
    return {
        "generated_at": timezone.now().isoformat(),
        "account": {
            "id": str(user.pk), "email": user.email, "full_name": user.full_name, "status": user.status,
            "mfa_enabled": user.mfa_enabled, "created_at": user.created_at.isoformat(),
            "last_login_at": user.last_login.isoformat() if user.last_login else None,
        },
        "profile": None if profile is None else {
            "national_id": profile.national_id, "phone": profile.phone,
            "date_of_birth": profile.date_of_birth.isoformat() if profile.date_of_birth else None,
            "address": profile.address,
        },
        "consents": [
            {"purpose": c.purpose, "granted_at": c.granted_at.isoformat(),
             "withdrawn_at": c.withdrawn_at.isoformat() if c.withdrawn_at else None}
            for c in Consent.objects.filter(user=user).order_by("granted_at", "id")
        ],
        "enrolments": [
            {"offering_id": str(e.offering_id), "course_code": e.offering.course.code,
             "role": e.role_in_course, "status": e.status, "enrolled_at": e.enrolled_at.isoformat()}
            for e in Enrolment.objects.filter(user=user).select_related("offering__course")
            .order_by("enrolled_at", "id")
        ],
        "grades": [
            {"course_code": g.enrolment.offering.course.code, "assessment_type": g.assessment_type,
             "assessment_id": str(g.assessment_id), "score": f"{g.score:.2f}"}
            for g in Grade.objects.filter(enrolment__user=user, status=GradeStatus.PUBLISHED)
            .select_related("enrolment__offering__course").order_by("created_at", "id")
        ],
        # requests the user made about their OWN grades (a student's appeals), with the (encrypted at rest) reason
        # and decision note; staff correction requests about other students are third-party data (Art. 15(4))
        "grade_requests": [
            {"id": str(r.pk), "grade_id": str(r.grade_id), "kind": r.kind, "reason": r.reason,
             "status": r.status, "decision_note": r.decision_note or "",
             "decided_at": r.decided_at.isoformat() if r.decided_at else None,
             "created_at": r.created_at.isoformat()}
            for r in GradeChangeRequest.objects.filter(requested_by=user, grade__enrolment__user=user)
            .order_by("created_at", "id")
        ],
        "submissions": [
            {"assignment_id": str(s.assignment_id), "answer_html": s.answer_html_sanitised,
             "submitted_at": s.submitted_at.isoformat(), "is_late": s.is_late}
            for s in Submission.objects.filter(student=user).order_by("submitted_at", "id")
        ],
        "submission_files": [  # metadata only, never the content or a storage path
            {"id": str(f.pk), "assignment_id": str(f.assignment_id), "original_filename": f.original_filename,
             "extension": f.extension, "size_bytes": f.size_bytes, "sha256": f.sha256,
             "received_at": f.received_at.isoformat(), "is_late": f.is_late, "scan_status": f.scan_status}
            for f in SubmissionFile.objects.filter(student=user).order_by("received_at", "id")
        ],
        "quiz_attempts": [  # never includes answer keys
            {"quiz_id": str(a.quiz_id), "started_at": a.started_at.isoformat(), "answers": a.answers_json,
             "score": None if a.score is None else f"{a.score:.2f}",
             "submitted_at": a.submitted_at.isoformat() if a.submitted_at else None}
            for a in QuizAttempt.objects.filter(student=user).order_by("started_at", "id")
        ],
        "messages": [
            {"id": str(m.pk), "direction": "sent" if m.author_id == user.pk else "received",
             "other_party_id": str(m.recipient_id if m.author_id == user.pk else m.author_id),
             "body": m.body_sanitised, "created_at": m.created_at.isoformat()}
            for m in (Message.objects.filter(author=user) | Message.objects.filter(recipient=user))
            .order_by("created_at", "id")
        ],
        "sessions": [
            {"id": str(s.pk), "ip": s.ip, "ua_family": s.ua_family, "created_at": s.created_at.isoformat(),
             "last_refreshed_at": s.last_refreshed_at.isoformat() if s.last_refreshed_at else None,
             "expires_at": s.expires_at.isoformat(), "revoked": s.revoked_at is not None}
            for s in UserSession.objects.filter(user=user).order_by("created_at", "id")
        ],
    }
