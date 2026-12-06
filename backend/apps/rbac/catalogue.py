"""Permission catalogue and role -> permission matrix. Single source of truth. FROZEN.

Changing this file is a security decision: it goes through design review, then
``manage.py sync_rbac`` (or the next deploy's migrate + sync) applies it.

Scope semantics of a permission code are encoded in its suffix:

* ``*_own``      -> rows the user owns (model.rbac.owner paths), regardless of grant scope.
* ``*_enrolled`` -> rows in offerings where the user has an ACTIVE STUDENT enrolment.
* anything else  -> rows inside the grant's scope (UNIVERSITY > FACULTY > DEPARTMENT > COURSE),
                    following model.rbac faculty/department/offering paths.

"SELF" endpoints (own profile, own sessions, own MFA, own consents, own DSRs, own
data export, messaging inbox) need only an authenticated ACTIVE user and act on
request.user; they take no object id from the client, so they have no code here.
"""

from __future__ import annotations

STUDENT, INSTRUCTOR, HOD, REGISTRAR, AUDITOR, SYSADMIN = (
    "STUDENT", "INSTRUCTOR", "HOD", "REGISTRAR", "AUDITOR", "SYSADMIN",
)

ROLES: dict[str, str] = {
    STUDENT: "Student",
    INSTRUCTOR: "Instructor",
    HOD: "Head of Department",
    REGISTRAR: "Registrar",
    AUDITOR: "Security Auditor",
    SYSADMIN: "System Administrator",
}

# Scope types each role may be granted at.
ROLE_ALLOWED_SCOPES: dict[str, set[str]] = {
    STUDENT: {"UNIVERSITY"},
    INSTRUCTOR: {"COURSE", "DEPARTMENT"},  # DEPARTMENT = course coordinator across a department
    HOD: {"DEPARTMENT", "FACULTY"},  # FACULTY = dean
    REGISTRAR: {"UNIVERSITY", "FACULTY"},
    AUDITOR: {"UNIVERSITY"},
    SYSADMIN: {"UNIVERSITY"},
}

PERMISSIONS: dict[str, str] = {
    # --- users and role grants ------------------------------------------------------
    "user.view": "List/view user accounts (no sensitive profile fields)",
    "user.lookup": "Search ACTIVE users by email/name (id, name and email; >= 3 chars, <= 20 rows), e.g. to assign instructors",
    "user.create": "Create accounts from registrar data",
    "user.update": "Change account status (suspend, lock, unlock, deactivate) and names",
    "profile.view_sensitive": "Decrypt and view national ID, phone, birth date, address (audited)",
    "role.view": "View role grants",
    "role.grant": "Grant roles (limited by GRANTABLE_ROLES; never to oneself)",
    "role.revoke": "End a role grant (sets valid_to)",
    "role.review": "Perform the termly access review of grants",
    "system.view_settings": "View non-secret system settings and health",
    # --- academic structure ---------------------------------------------------------
    "faculty.manage": "Create/update faculties",
    "department.manage": "Create/update departments",
    "programme.manage": "Create/update programmes",
    "term.manage": "Create/update terms and set the current term",
    "course.manage": "Create/update courses",
    "offering.manage": "Create/update course offerings (sections) and their status",
    "offering.view": "View offerings in scope",
    "enrolment.manage": "Enrol/withdraw students",
    "enrolment.view": "View enrolment lists in scope",
    "enrolment.view_own": "View own enrolments",
    "instructor.assign": "Assign/unassign instructors to offerings (term-limited COURSE grants)",
    # --- course delivery ------------------------------------------------------------
    "content.manage": "Create/update/publish modules and content items",
    "content.view": "View all modules/content in scope (incl. unpublished)",
    "content.view_enrolled": "View published modules/content of enrolled offerings",
    "announcement.manage": "Post/edit course announcements",
    "announcement.view": "View course announcements in scope",
    "announcement.view_enrolled": "View announcements of enrolled offerings",
    "announcement.manage_public": "Post/edit university-wide public announcements (offering_id NULL)",
    "forum.view": "Read forums in scope",
    "forum.view_enrolled": "Read forums of enrolled offerings",
    "forum.post": "Post in forums in scope",
    "forum.post_enrolled": "Post in forums of enrolled offerings",
    "forum.moderate": "Remove forum posts in scope",
    "message.send": "Send private messages (recipient rules in SPEC)",
    "attendance.manage": "Record attendance in scope",
    "attendance.view": "View attendance in scope",
    "attendance.view_own": "View own attendance",
    # --- assessment -----------------------------------------------------------------
    "assignment.manage": "Create/update assignments",
    "assignment.view": "View assignments in scope",
    "assignment.view_enrolled": "View assignments of enrolled offerings",
    "submission.create_own": "Submit/resubmit own answer (server deadline rules)",
    "submission.view": "View submissions in scope",
    "submission.view_own": "View own submissions",
    "quiz.manage": "Create/update quizzes and questions (incl. answer keys)",
    "quiz.view": "View quizzes in scope (no answer keys via API)",
    "quiz.view_enrolled": "View quizzes of enrolled offerings",
    "quiz.attempt_own": "Start/answer/submit own quiz attempt (server timer)",
    "quiz_attempt.view": "View quiz attempts in scope",
    "quiz_attempt.view_own": "View own quiz attempts",
    "quiz_attempt.grade": "Mark SHORT/ESSAY answers in scope",
    "grade.enter": "Create/update DRAFT grades and submit them for approval",
    "grade.view": "View grades in scope",
    "grade.view_own": "View own PUBLISHED grades",
    "grade.approve": "Approve or return SUBMITTED grades (never own)",
    "grade.publish": "Publish APPROVED grades",
    "grade_history.view": "View grade change history in scope",
    "grade_request.create": "Request a correction to a PUBLISHED grade",
    "grade_request.create_own": "Appeal an own PUBLISHED grade",
    "grade_request.view": "View grade change requests/appeals in scope",
    "grade_request.view_own": "View own appeals",
    "grade_request.decide": "Approve/reject grade change requests and appeals (never own request)",
    # --- records and reporting ------------------------------------------------------
    "transcript.view": "Generate/view transcripts in scope",
    "transcript.view_own": "View own transcript (also after graduation)",
    "certificate.view": "Generate/view completion certificates in scope",
    "certificate.view_own": "View own certificates",
    "report.view": "View progress dashboards in scope",
    "report.export": "Export reports (audited; rate-limited)",
    # --- audit and privacy ----------------------------------------------------------
    "audit.view": "Read audit logs and security events",
    "audit.verify": "Run the audit hash-chain verification",
    "dsr.view": "View data-subject requests",
    "dsr.process": "Process data-subject requests (export/rectify/erase)",
}

_STUDENT = {
    "enrolment.view_own", "content.view_enrolled", "announcement.view_enrolled", "forum.view_enrolled",
    "forum.post_enrolled", "message.send", "attendance.view_own", "assignment.view_enrolled",
    "submission.create_own", "submission.view_own", "quiz.view_enrolled", "quiz.attempt_own",
    "quiz_attempt.view_own", "grade.view_own", "grade_request.create_own", "grade_request.view_own",
    "transcript.view_own", "certificate.view_own",
}

_INSTRUCTOR = {
    "offering.view", "enrolment.view", "content.manage", "content.view", "announcement.manage",
    "announcement.view", "forum.view", "forum.post", "forum.moderate", "message.send",
    "attendance.manage", "attendance.view", "assignment.manage", "assignment.view", "submission.view",
    "quiz.manage", "quiz.view", "quiz_attempt.view", "quiz_attempt.grade", "grade.enter", "grade.view",
    "grade.publish", "grade_history.view", "grade_request.create", "grade_request.view", "report.view",
}

_HOD = {
    "user.lookup", "role.view", "role.review", "offering.view", "enrolment.view", "instructor.assign",
    "content.view", "announcement.view", "forum.view", "message.send", "attendance.view",
    "assignment.view", "submission.view", "quiz.view", "quiz_attempt.view", "grade.view",
    "grade.approve", "grade_history.view", "grade_request.view", "grade_request.decide",
    "transcript.view", "report.view", "report.export",
}  # deliberately no grade.enter: "cannot edit grades directly"

_REGISTRAR = {
    "user.view", "user.lookup", "user.create", "user.update", "profile.view_sensitive", "role.view",
    "role.grant", "role.revoke", "faculty.manage", "department.manage", "programme.manage",
    "term.manage", "course.manage", "offering.manage", "offering.view", "enrolment.manage",
    "enrolment.view", "announcement.manage_public", "message.send", "attendance.view", "grade.view",
    "grade_history.view", "grade_request.create", "grade_request.view", "transcript.view",
    "certificate.view", "report.view", "report.export", "dsr.process",
}

_AUDITOR = {
    "user.view", "role.view", "grade_history.view", "audit.view", "audit.verify", "dsr.view",
}  # read-only by construction

_SYSADMIN = {
    "user.view", "user.lookup", "user.create", "user.update", "role.view", "role.grant",
    "role.revoke", "role.review", "system.view_settings", "audit.view", "dsr.view", "dsr.process",
    "announcement.manage_public",
}  # deliberately no academic data and no profile.view_sensitive (insider risk R8)

ROLE_PERMISSIONS: dict[str, set[str]] = {
    STUDENT: _STUDENT,
    INSTRUCTOR: _INSTRUCTOR,
    HOD: _HOD,
    REGISTRAR: _REGISTRAR,
    AUDITOR: _AUDITOR,
    SYSADMIN: _SYSADMIN,
}

# Which roles a granter may hand out, keyed by the permission used to grant and the
# granter's matching role. Granting SYSADMIN additionally requires a second SYSADMIN
# approval (two-person rule; WP2 implements it via a pending grant, see SPEC).
GRANTABLE_ROLES: dict[str, dict[str, set[str]]] = {
    "role.grant": {
        SYSADMIN: {STUDENT, INSTRUCTOR, HOD, REGISTRAR, AUDITOR, SYSADMIN},
        REGISTRAR: {STUDENT, INSTRUCTOR},
    },
    "instructor.assign": {HOD: {INSTRUCTOR}},
}


def validate_catalogue() -> None:
    """Fails fast on typos (called by tests and sync_rbac)."""
    for role, perms in ROLE_PERMISSIONS.items():
        unknown = perms - PERMISSIONS.keys()
        if unknown:
            raise ValueError(f"{role} references unknown permissions: {sorted(unknown)}")
    for code in PERMISSIONS:
        resource, _, action = code.partition(".")
        if not resource or not action:
            raise ValueError(f"bad permission code {code!r}")
    if not (set(ROLE_PERMISSIONS) == set(ROLES) == set(ROLE_ALLOWED_SCOPES)):
        raise ValueError("ROLE_PERMISSIONS, ROLES and ROLE_ALLOWED_SCOPES must list the same roles")


def sync_catalogue(Role, Permission, RolePermission) -> dict[str, int]:
    """Idempotently make the DB match the catalogue. Works with historical models (migrations)."""
    validate_catalogue()
    stats = {"roles": 0, "permissions": 0, "links_added": 0, "links_removed": 0, "permissions_removed": 0}
    roles = {}
    for code, name in ROLES.items():
        role, created = Role.objects.update_or_create(code=code, defaults={"name": name, "is_system": True})
        roles[code] = role
        stats["roles"] += int(created)
    perms = {}
    for code in PERMISSIONS:
        resource, _, action = code.partition(".")
        perm, created = Permission.objects.update_or_create(
            code=code, defaults={"resource": resource, "action": action}
        )
        perms[code] = perm
        stats["permissions"] += int(created)
    stale = Permission.objects.exclude(code__in=list(PERMISSIONS))
    stats["permissions_removed"] = stale.count()
    stale.delete()
    for role_code, codes in ROLE_PERMISSIONS.items():
        role = roles[role_code]
        existing = set(
            RolePermission.objects.filter(role=role).values_list("permission__code", flat=True)
        )
        for code in codes - existing:
            RolePermission.objects.create(role=role, permission=perms[code])
            stats["links_added"] += 1
        removed = existing - codes
        if removed:
            RolePermission.objects.filter(role=role, permission__code__in=removed).delete()
            stats["links_removed"] += len(removed)
    return stats
