"""Academic structure: faculties, departments, programmes, terms, courses, course_offerings,
enrolments. FROZEN (see SPEC change control)."""

from django.conf import settings
from django.db import models

from apps.core.models import UUIDModel, enum_check
from apps.core.scoping import ScopePaths


class Faculty(UUIDModel):
    name = models.TextField(unique=True)
    dean_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                  related_name="+")

    rbac = ScopePaths(faculty="id")

    class Meta:
        db_table = "faculties"
        ordering = ["name"]


class Department(UUIDModel):
    faculty = models.ForeignKey(Faculty, on_delete=models.PROTECT, related_name="departments")
    name = models.TextField()
    head_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                  related_name="+")

    rbac = ScopePaths(faculty="faculty_id", department="id")

    class Meta:
        db_table = "departments"
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["faculty", "name"], name="departments_faculty_name_unique")]


class ProgrammeLevel(models.TextChoices):
    UNDERGRADUATE = "UNDERGRADUATE"
    POSTGRADUATE = "POSTGRADUATE"


class Programme(UUIDModel):
    department = models.ForeignKey(Department, on_delete=models.PROTECT, related_name="programmes")
    name = models.TextField()
    level = models.CharField(max_length=16, choices=ProgrammeLevel.choices)
    credits = models.PositiveIntegerField()

    rbac = ScopePaths(faculty="department__faculty_id", department="department_id")

    class Meta:
        db_table = "programmes"
        constraints = [
            enum_check("level", ProgrammeLevel, "programmes_level_valid"),
            models.CheckConstraint(condition=models.Q(credits__gt=0), name="programmes_credits_gt_0"),
        ]


class Term(UUIDModel):
    name = models.TextField(unique=True)
    start_date = models.DateField()
    end_date = models.DateField()
    is_current = models.BooleanField(default=False)

    class Meta:
        db_table = "terms"
        ordering = ["-start_date"]
        constraints = [
            models.CheckConstraint(condition=models.Q(end_date__gt=models.F("start_date")),
                                   name="terms_end_after_start"),
            models.UniqueConstraint(fields=["is_current"], condition=models.Q(is_current=True),
                                    name="terms_single_current"),
        ]


class Course(UUIDModel):
    department = models.ForeignKey(Department, on_delete=models.PROTECT, related_name="courses")
    code = models.CharField(max_length=32, unique=True)
    title = models.TextField()
    credits = models.PositiveIntegerField()

    rbac = ScopePaths(faculty="department__faculty_id", department="department_id")

    class Meta:
        db_table = "courses"
        ordering = ["code"]
        constraints = [models.CheckConstraint(condition=models.Q(credits__gt=0), name="courses_credits_gt_0")]


class OfferingStatus(models.TextChoices):
    DRAFT = "DRAFT"
    OPEN = "OPEN"
    CLOSED = "CLOSED"
    ARCHIVED = "ARCHIVED"


class CourseOffering(UUIDModel):
    course = models.ForeignKey(Course, on_delete=models.PROTECT, related_name="offerings")
    term = models.ForeignKey(Term, on_delete=models.PROTECT, related_name="offerings")
    section = models.CharField(max_length=16)
    coordinator = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                    related_name="+")
    status = models.CharField(max_length=16, choices=OfferingStatus.choices, default=OfferingStatus.DRAFT)

    rbac = ScopePaths(faculty="course__department__faculty_id", department="course__department_id",
                      offering="id")

    class Meta:
        db_table = "course_offerings"
        constraints = [
            enum_check("status", OfferingStatus, "course_offerings_status_valid"),
            models.UniqueConstraint(fields=["course", "term", "section"], name="course_offerings_unique_section"),
        ]


class RoleInCourse(models.TextChoices):
    STUDENT = "STUDENT"
    INSTRUCTOR = "INSTRUCTOR"


class EnrolmentStatus(models.TextChoices):
    ACTIVE = "ACTIVE"
    WITHDRAWN = "WITHDRAWN"
    COMPLETED = "COMPLETED"  # course finished; alumni keep read access to own records


class Enrolment(UUIDModel):
    """Roster row. INSTRUCTOR rows mirror COURSE-scope INSTRUCTOR grants (created together by
    the instructor-assignment service); authorisation always comes from user_roles."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="enrolments")
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, related_name="enrolments")
    role_in_course = models.CharField(max_length=16, choices=RoleInCourse.choices, default=RoleInCourse.STUDENT)
    status = models.CharField(max_length=16, choices=EnrolmentStatus.choices, default=EnrolmentStatus.ACTIVE)
    enrolled_at = models.DateTimeField(auto_now_add=True)

    rbac = ScopePaths(faculty="offering__course__department__faculty_id",
                      department="offering__course__department_id", offering="offering_id", owner=("user_id",))

    class Meta:
        db_table = "enrolments"
        constraints = [
            enum_check("role_in_course", RoleInCourse, "enrolments_role_valid"),
            enum_check("status", EnrolmentStatus, "enrolments_status_valid"),
            models.UniqueConstraint(fields=["user", "offering"], name="enrolments_one_per_user_offering"),
        ]
