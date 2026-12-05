"""Shared helpers for the grade free-text encryption tests (M07-02, D43)."""

from decimal import Decimal

from django.db import connection

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Grade


def make_grade(world, score="70.00", assessment_id=None):
    return Grade.objects.create(
        enrolment=Enrolment.objects.get(user=world.student, offering=world.offering_cs),
        assessment_type=AssessmentType.FINAL, assessment_id=assessment_id or world.offering_cs.pk,
        score=Decimal(score),
        status="PUBLISHED", graded_by=world.instructor_cs, approved_by=world.hod_cs,
    )


def raw_value(table, column, pk):
    """Raw stored value of ``column`` for the row ``pk`` (bypasses every model field)."""
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {column} FROM {table} WHERE id = %s",
                       [str(pk) if connection.vendor == "postgresql" else pk.hex])
        value = cursor.fetchone()[0]
    return None if value is None else bytes(value) if not isinstance(value, str) else value
