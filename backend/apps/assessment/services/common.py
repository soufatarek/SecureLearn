from django.http import Http404

from apps.academics.models import CourseOffering
from apps.academics.services import is_student_of
from apps.audit.services import Outcome, record
from apps.rbac.services import blocked_by_student_rule, scope_filter

from .errors import SodViolation

_OFFERING_PATHS = ("offering", "quiz.offering", "assignment.offering", "enrolment.offering",
                   "grade.enrolment.offering")
_SOD_MESSAGE = "You cannot act as staff on an offering you are enrolled in as a student."


def offering_of(obj) -> CourseOffering:
    """The offering an assessment row belongs to (assignment, quiz, question, attempt, grade, request)."""
    if isinstance(obj, CourseOffering):
        return obj
    for path in _OFFERING_PATHS:
        cur = obj
        for part in path.split("."):
            cur = getattr(cur, part, None)
            if cur is None:
                break
        if cur is not None:
            return cur
    raise LookupError(f"no offering for {type(obj).__name__}")


def _sod_denied(action, *, request, object_type, object_id):
    if action:
        record(action, request=request, object_type=object_type, object_id=object_id, outcome=Outcome.DENIED)
    raise SodViolation(_SOD_MESSAGE)  # unmarked 403s are audited by the global handler (D21)


def forbid_student_of(user, offering, *, read: bool, action: str | None = None, request=None) -> None:
    """Separation of duties (D25): an ACTIVE STUDENT of an offering cannot use staff permissions on it,
    even through a DEPARTMENT/FACULTY/UNIVERSITY grant. rbac.services already drops such rows from every
    staff scope; this explicit check is defence in depth. Reads 404; writes raise SodViolation (403)."""
    if not is_student_of(user, offering):
        return
    if read:
        raise Http404
    _sod_denied(action, request=request, object_type="offering", object_id=offering.pk)


def deny_if_student_rule(user, queryset, perms, *, action: str | None = None, request=None,
                         object_type: str = "offering", object_id="") -> None:
    """A staff WRITE found no row: when the row is out of reach only because the caller studies in its
    offering (D25), answer an audited 403 ``sod_violation`` instead of 404. Otherwise return (caller 404s)."""
    if blocked_by_student_rule(user, queryset, perms):
        _sod_denied(action, request=request, object_type=object_type, object_id=object_id)


def get_scoped(user, model, perms, **lookup):
    """Fetch one row the user can reach through ``perms`` or raise 404 (no existence oracle)."""
    obj = scope_filter(user, model.objects.all(), perms).filter(**lookup).first()
    if obj is None:
        raise Http404
    return obj


def get_scoped_staff(user, model, perms, *, write: bool = False, action: str | None = None, request=None, **lookup):
    """get_scoped for staff-facing endpoints. Rows of offerings the caller studies in are out of scope
    (D25): reads 404, writes 403 ``sod_violation`` (audited as ``action``)."""
    obj = scope_filter(user, model.objects.all(), perms).filter(**lookup).first()
    if obj is None:
        if write:
            deny_if_student_rule(user, model.objects.filter(**lookup), perms, action=action, request=request,
                                 object_type="offering" if model is CourseOffering else model.__name__.lower(),
                                 object_id=lookup.get("pk", ""))
        raise Http404
    forbid_student_of(user, offering_of(obj), read=not write, action=action, request=request)
    return obj


def get_scoped_offering(user, offering_id, perms, *, write: bool = False, action: str | None = None,
                        request=None) -> CourseOffering:
    if write:
        return get_scoped_staff(user, CourseOffering, perms, write=True, action=action, request=request,
                                pk=offering_id)
    return get_scoped(user, CourseOffering, perms, pk=offering_id)
