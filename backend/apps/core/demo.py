"""Synthetic demo/test data ("test systems hold only synthetic data").

``build_world(password)`` creates two departments, one current term, two offerings and one
user per role with correctly scoped grants. Used by ``manage.py seed_demo`` and by the
pytest ``world`` fixture (backend/conftest.py), so every work package tests against the
same shape of data.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from django.db import transaction
from django.utils import timezone

from apps.academics.models import Course, CourseOffering, Department, Enrolment, Faculty, OfferingStatus, Term
from apps.accounts.models import User
from apps.rbac.models import ScopeType
from apps.rbac.services import grant_role


@dataclass
class World:
    faculty: Faculty
    dept_cs: Department
    dept_math: Department
    term: Term
    course_cs: Course
    course_math: Course
    offering_cs: CourseOffering
    offering_math: CourseOffering
    sysadmin: User
    registrar: User
    hod_cs: User
    instructor_cs: User
    instructor_math: User
    auditor: User
    student: User
    student_other: User  # enrolled in MATH only


def _user(email: str, name: str, password: str | None) -> User:
    user = User.objects.filter(email=email).first()
    if user is None:
        user = User.objects.create_user(email=email, password=password, full_name=name)
    return user


@transaction.atomic
def build_world(password: str | None = None, domain: str = "demo.securelearn.invalid") -> World:
    today = timezone.now().date()
    faculty, _ = Faculty.objects.get_or_create(name="Faculty of Computing and Science")
    dept_cs, _ = Department.objects.get_or_create(faculty=faculty, name="Computer Science")
    dept_math, _ = Department.objects.get_or_create(faculty=faculty, name="Mathematics")
    term = Term.objects.filter(is_current=True).first() or Term.objects.create(
        name=f"Demo term {today.year}", start_date=today - datetime.timedelta(days=30),
        end_date=today + datetime.timedelta(days=90), is_current=True,
    )
    course_cs, _ = Course.objects.get_or_create(code="CS101", defaults={
        "department": dept_cs, "title": "Secure Programming", "credits": 15})
    course_math, _ = Course.objects.get_or_create(code="MA101", defaults={
        "department": dept_math, "title": "Discrete Mathematics", "credits": 15})
    offering_cs, _ = CourseOffering.objects.get_or_create(course=course_cs, term=term, section="A",
                                                          defaults={"status": OfferingStatus.OPEN})
    offering_math, _ = CourseOffering.objects.get_or_create(course=course_math, term=term, section="A",
                                                            defaults={"status": OfferingStatus.OPEN})

    u = {key: _user(f"{key}@{domain}", name, password) for key, name in [
        ("sysadmin", "Demo SysAdmin"), ("registrar", "Demo Registrar"), ("hod_cs", "Demo HoD CS"),
        ("instructor_cs", "Demo Instructor CS"), ("instructor_math", "Demo Instructor Maths"),
        ("auditor", "Demo Auditor"), ("student", "Demo Student"), ("student_other", "Demo Student Two"),
    ]}

    def has(user, role):
        return user.role_grants.filter(role__code=role).exists()

    if not has(u["sysadmin"], "SYSADMIN"):
        grant_role(user=u["sysadmin"], role_code="SYSADMIN", scope_type=ScopeType.UNIVERSITY, granted_by=None)
    for key, role in [("registrar", "REGISTRAR"), ("auditor", "AUDITOR")]:
        if not has(u[key], role):
            grant_role(user=u[key], role_code=role, scope_type=ScopeType.UNIVERSITY, granted_by=u["sysadmin"])
    if not has(u["hod_cs"], "HOD"):
        grant_role(user=u["hod_cs"], role_code="HOD", scope_type=ScopeType.DEPARTMENT, scope_id=dept_cs.pk,
                   granted_by=u["sysadmin"])
    term_end = timezone.make_aware(datetime.datetime.combine(term.end_date, datetime.time.max))
    for key, offering in [("instructor_cs", offering_cs), ("instructor_math", offering_math)]:
        if not has(u[key], "INSTRUCTOR"):
            grant_role(user=u[key], role_code="INSTRUCTOR", scope_type=ScopeType.COURSE, scope_id=offering.pk,
                       granted_by=u["registrar"], valid_to=term_end)
            Enrolment.objects.get_or_create(user=u[key], offering=offering, defaults={"role_in_course": "INSTRUCTOR"})
    for key, offerings in [("student", [offering_cs, offering_math]), ("student_other", [offering_math])]:
        if not has(u[key], "STUDENT"):
            grant_role(user=u[key], role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=u["registrar"])
        for offering in offerings:
            Enrolment.objects.get_or_create(user=u[key], offering=offering)

    return World(faculty, dept_cs, dept_math, term, course_cs, course_math, offering_cs, offering_math, **u)


STAFF_KEYS = ("sysadmin", "registrar", "hod_cs", "instructor_cs", "instructor_math", "auditor")
LOCKOUT_EMAIL = "dast_lockout@demo.securelearn.invalid"
THIRD_STUDENT_KEY = "student_third"


@transaction.atomic
def build_extra_students(world: World, password: str | None, domain: str = "demo.securelearn.invalid") -> dict:
    """Two more students for the DAST suite (WP6): ``dast_lockout`` (the brute-force victim, so no other test
    account is ever locked) and ``student_third`` (a third owner for IDOR tests, enrolled in CS only).
    Get-or-create, so it is safe to run again."""
    students = {
        "dast_lockout": (LOCKOUT_EMAIL, "DAST Lockout Student", [world.offering_math]),
        THIRD_STUDENT_KEY: (f"{THIRD_STUDENT_KEY}@{domain}", "Demo Student Three", [world.offering_cs]),
    }
    out = {}
    for key, (email, name, offerings) in students.items():
        user = _user(email, name, password)
        if not user.role_grants.filter(role__code="STUDENT").exists():
            grant_role(user=user, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=world.registrar)
        for offering in offerings:
            Enrolment.objects.get_or_create(user=user, offering=offering)
        out[key] = user
    return out
