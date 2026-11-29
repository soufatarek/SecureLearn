"""Serializers for the academics API. Explicit field lists only (R-SERIALIZER).

Parent foreign keys (faculty of a department, department of a course, course/term of an
offering) can be set on create but never changed afterwards: moving a record between scopes
would need a second authorisation check, so it is refused instead.
"""

from __future__ import annotations

from rest_framework import serializers

from .models import (Course, CourseOffering, Department, Enrolment, EnrolmentStatus, Faculty, Programme, Term)


class _ImmutableParentsMixin:
    """Reject attempts to change create-only fields on update."""

    immutable_fields: tuple[str, ...] = ()

    def validate(self, attrs):
        if self.instance is not None:
            for name in self.immutable_fields:
                if name in attrs and attrs[name] != getattr(self.instance, name):
                    raise serializers.ValidationError({name: ["Cannot be changed after creation."]})
        return attrs


class FacultySerializer(serializers.ModelSerializer):
    class Meta:
        model = Faculty
        fields = ["id", "name", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]


class DepartmentSerializer(_ImmutableParentsMixin, serializers.ModelSerializer):
    immutable_fields = ("faculty",)
    faculty_name = serializers.CharField(source="faculty.name", read_only=True)

    class Meta:
        model = Department
        fields = ["id", "faculty", "faculty_name", "name", "created_at", "updated_at"]
        read_only_fields = ["id", "faculty_name", "created_at", "updated_at"]


class ProgrammeSerializer(_ImmutableParentsMixin, serializers.ModelSerializer):
    immutable_fields = ("department",)
    credits = serializers.IntegerField(min_value=1, max_value=100000)
    department_name = serializers.CharField(source="department.name", read_only=True)

    class Meta:
        model = Programme
        fields = ["id", "department", "department_name", "name", "level", "credits", "created_at", "updated_at"]
        read_only_fields = ["id", "department_name", "created_at", "updated_at"]


class TermSerializer(serializers.ModelSerializer):
    class Meta:
        model = Term
        fields = ["id", "name", "start_date", "end_date", "is_current", "created_at", "updated_at"]
        read_only_fields = ["id", "is_current", "created_at", "updated_at"]  # set via make-current

    def validate(self, attrs):
        start = attrs.get("start_date", getattr(self.instance, "start_date", None))
        end = attrs.get("end_date", getattr(self.instance, "end_date", None))
        if start and end and end <= start:
            raise serializers.ValidationError({"end_date": ["Must be after the start date."]})
        return attrs


class CourseSerializer(_ImmutableParentsMixin, serializers.ModelSerializer):
    immutable_fields = ("department",)
    credits = serializers.IntegerField(min_value=1, max_value=100000)
    department_name = serializers.CharField(source="department.name", read_only=True)

    class Meta:
        model = Course
        fields = ["id", "department", "department_name", "code", "title", "credits", "created_at", "updated_at"]
        read_only_fields = ["id", "department_name", "created_at", "updated_at"]


class OfferingSerializer(_ImmutableParentsMixin, serializers.ModelSerializer):
    immutable_fields = ("course", "term")
    course_code = serializers.CharField(source="course.code", read_only=True)
    course_title = serializers.CharField(source="course.title", read_only=True)
    course_credits = serializers.IntegerField(source="course.credits", read_only=True)
    department_id = serializers.UUIDField(source="course.department_id", read_only=True)
    department_name = serializers.CharField(source="course.department.name", read_only=True)
    term_name = serializers.CharField(source="term.name", read_only=True)

    class Meta:
        model = CourseOffering
        fields = ["id", "course", "course_code", "course_title", "course_credits", "department_id",
                  "department_name", "term", "term_name", "section", "status", "created_at", "updated_at"]
        # status changes go through the lifecycle check in the view; new offerings are always DRAFT
        read_only_fields = ["id", "course_code", "course_title", "course_credits", "department_id",
                            "department_name", "term_name", "created_at", "updated_at"]
        extra_kwargs = {"status": {"required": False}}


class PublicCatalogueSerializer(serializers.ModelSerializer):
    """Public fields only: no personal data, no internal grant/enrolment information."""

    course_code = serializers.CharField(source="course.code", read_only=True)
    course_title = serializers.CharField(source="course.title", read_only=True)
    credits = serializers.IntegerField(source="course.credits", read_only=True)
    department = serializers.CharField(source="course.department.name", read_only=True)
    term = serializers.CharField(source="term.name", read_only=True)

    class Meta:
        model = CourseOffering
        fields = ["id", "course_code", "course_title", "credits", "department", "term", "section"]
        read_only_fields = fields


class EnrolmentSerializer(serializers.ModelSerializer):
    """Roster row. Shows the member's display name, never e-mail or profile data."""

    user_id = serializers.UUIDField(read_only=True)
    user_full_name = serializers.CharField(source="user.full_name", read_only=True)

    class Meta:
        model = Enrolment
        fields = ["id", "user_id", "user_full_name", "offering", "role_in_course", "status", "enrolled_at"]
        read_only_fields = fields


class EnrolmentCreateSerializer(serializers.Serializer):
    user_id = serializers.UUIDField()


class EnrolmentUpdateSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=[EnrolmentStatus.WITHDRAWN, EnrolmentStatus.COMPLETED])


class MyEnrolmentSerializer(serializers.ModelSerializer):
    offering_id = serializers.UUIDField(read_only=True)
    course_code = serializers.CharField(source="offering.course.code", read_only=True)
    course_title = serializers.CharField(source="offering.course.title", read_only=True)
    credits = serializers.IntegerField(source="offering.course.credits", read_only=True)
    term_name = serializers.CharField(source="offering.term.name", read_only=True)
    section = serializers.CharField(source="offering.section", read_only=True)
    offering_status = serializers.CharField(source="offering.status", read_only=True)

    class Meta:
        model = Enrolment
        fields = ["id", "offering_id", "course_code", "course_title", "credits", "term_name", "section",
                  "offering_status", "role_in_course", "status", "enrolled_at"]
        read_only_fields = fields


class InstructorSerializer(serializers.Serializer):
    """Active COURSE-scope INSTRUCTOR grant, flattened. Built from dicts by the view."""

    grant_id = serializers.UUIDField()
    user_id = serializers.UUIDField()
    full_name = serializers.CharField()
    valid_to = serializers.DateTimeField(allow_null=True)


class InstructorAssignSerializer(serializers.Serializer):
    user_id = serializers.UUIDField()
