import csv
import io
import uuid

import pytest
from django.urls import reverse

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Grade, GradeStatus
from apps.audit.models import AuditLog
from apps.records import services

pytestmark = pytest.mark.django_db


def make_final(world, student, offering, score, status=GradeStatus.PUBLISHED, enrol_status=None):
    enrolment = Enrolment.objects.get(user=student, offering=offering)
    if enrol_status:
        enrolment.status = enrol_status
        enrolment.save()
    approved = world.hod_cs if status in (GradeStatus.APPROVED, GradeStatus.PUBLISHED) else None
    return Grade.objects.create(
        enrolment=enrolment, assessment_type=AssessmentType.FINAL, assessment_id=offering.pk, score=score,
        status=status, graded_by=world.instructor_cs, approved_by=approved)


def test_anonymous_is_401(api_client):
    assert api_client.get(reverse("records:my-transcript")).status_code == 401


def test_student_transcript_shows_only_published(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    make_final(world, world.student, world.offering_math, "90.00", status=GradeStatus.APPROVED)
    res = client_for(world.student).get(reverse("records:my-transcript"))
    assert res.status_code == 200
    assert [r["course_code"] for r in res.data["rows"]] == ["CS101"]
    assert res.data["credits_passed"] == 15
    assert res.data["rows"][0]["score"] == "72.00"


def test_transcript_includes_completed_enrolments_and_is_read_only(world, client_for):
    make_final(world, world.student, world.offering_cs, "55.00", enrol_status="COMPLETED")
    Enrolment.objects.filter(user=world.student, offering=world.offering_math).update(status="WITHDRAWN")
    client = client_for(world.student)
    res = client.get(reverse("records:my-transcript"))
    assert res.data["rows"][0]["enrolment_status"] == "COMPLETED"
    assert res.data["read_only"] is True
    assert client.post(reverse("records:my-transcript"), {}).status_code in (403, 405)


def test_student_cannot_see_another_transcript(world, client_for):
    make_final(world, world.student_other, world.offering_math, "80.00")
    res = client_for(world.student).get(reverse("records:transcript", args=[world.student_other.pk]))
    assert res.status_code == 403


def test_registrar_reads_any_transcript_and_it_is_audited(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    res = client_for(world.registrar).get(reverse("records:transcript", args=[world.student.pk]))
    assert res.status_code == 200 and len(res.data["rows"]) == 1
    entry = AuditLog.objects.filter(action="transcript.view").latest("id")
    assert entry.object_id == str(world.student.pk) and entry.actor_id == world.registrar.pk


def test_hod_only_sees_own_department_rows_and_404_outside(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    make_final(world, world.student, world.offering_math, "65.00")
    client = client_for(world.hod_cs)
    res = client.get(reverse("records:transcript", args=[world.student.pk]))
    assert [r["course_code"] for r in res.data["rows"]] == ["CS101"]
    # student_other is only in MATH: nothing in the HoD's department -> 404, not data
    assert client.get(reverse("records:transcript", args=[world.student_other.pk])).status_code == 404


def test_unknown_user_is_404_for_registrar(world, client_for):
    res = client_for(world.registrar).get(reverse("records:transcript", args=[uuid.uuid4()]))
    assert res.status_code == 404


def test_certificates_only_for_completed_passing(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00", enrol_status="COMPLETED")
    make_final(world, world.student, world.offering_math, "30.00", enrol_status="COMPLETED")
    res = client_for(world.student).get(reverse("records:my-certificates"))
    assert [c["course"]["code"] for c in res.data["results"]] == ["CS101"]
    assert len(res.data["results"][0]["verification_code"]) == 16
    assert client_for(world.student).get(reverse("records:certificates", args=[world.student.pk])).status_code == 403
    assert client_for(world.registrar).get(reverse("records:certificates", args=[world.student.pk])).status_code == 200
    assert AuditLog.objects.filter(action="certificate.view").exists()


def test_my_progress(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    res = client_for(world.student).get(reverse("records:my-progress"))
    assert res.status_code == 200
    cs = next(r for r in res.data["results"] if r["course_code"] == "CS101")
    assert cs["final_score"] == "72.00"


def test_my_progress_counts_per_offering_in_constant_queries(world, client_for):
    """Assignment, submission and attendance figures stay per offering after the N+1 fix (grouped queries), other
    students' rows are not counted, and the query count does not grow with the number of enrolments."""
    import datetime

    from django.db import connection
    from django.test.utils import CaptureQueriesContext
    from django.utils import timezone

    from apps.assessment.models import Assignment, Submission
    from apps.delivery.models import Attendance

    due = timezone.now() + datetime.timedelta(days=7)
    cs = [Assignment.objects.create(offering=world.offering_cs, title=f"CS {n}", instructions="x", due_at=due,
                                    max_score="100.00") for n in range(3)]
    math = Assignment.objects.create(offering=world.offering_math, title="M", instructions="x", due_at=due,
                                     max_score="100.00")
    Submission.objects.create(assignment=cs[0], student=world.student, answer_html_sanitised="a")
    Submission.objects.create(assignment=cs[1], student=world.student, answer_html_sanitised="b")
    Submission.objects.create(assignment=math, student=world.student_other, answer_html_sanitised="c")
    today = timezone.now().date()
    for n, status in enumerate(["PRESENT", "LATE", "ABSENT", "PRESENT"]):
        Attendance.objects.create(offering=world.offering_cs, user=world.student,
                                  session_date=today - datetime.timedelta(days=n), status=status)
    Attendance.objects.create(offering=world.offering_math, user=world.student_other, session_date=today,
                              status="PRESENT")
    client = client_for(world.student)
    client.get(reverse("records:my-progress"))
    with CaptureQueriesContext(connection) as ctx:
        res = client.get(reverse("records:my-progress"))
    rows = {r["course_code"]: r for r in res.data["results"]}
    assert (rows["CS101"]["assignments_total"], rows["CS101"]["assignments_submitted"]) == (3, 2)
    assert rows["CS101"]["attendance_rate"] == 0.75
    assert (rows["MA101"]["assignments_total"], rows["MA101"]["assignments_submitted"]) == (1, 0)
    assert rows["MA101"]["attendance_rate"] is None  # student_other's attendance is not the student's
    view_queries = [q for q in ctx.captured_queries
                    if any(t in q["sql"] for t in ('"assignments"', '"submissions"', '"attendance"'))]
    assert len(view_queries) == 3  # one per measure, not three per enrolment


def test_progress_report_scope_and_small_cohort_suppression(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    assert client_for(world.student).get(reverse("records:report-progress")).status_code == 403
    res = client_for(world.hod_cs).get(reverse("records:report-progress"))
    assert [r["course_code"] for r in res.data["results"]] == ["CS101"]  # HoD: own department only
    row = res.data["results"][0]
    assert row["suppressed"] is True and row["mean_grade"] is None  # cohort < 5
    instr = client_for(world.instructor_cs).get(reverse("records:report-progress"))
    assert [r["course_code"] for r in instr.data["results"]] == ["CS101"]
    reg = client_for(world.registrar).get(reverse("records:report-progress"))
    assert len(reg.data["results"]) == 2


def test_export_forbidden_for_instructor_and_student(world, client_for):
    for user in (world.instructor_cs, world.student):
        res = client_for(user).post(reverse("records:report-export"), {"report": "grades"})
        assert res.status_code == 403


def test_export_is_audited_csv_and_neutralises_injection(world, client_for):
    world.student.full_name = '=HYPERLINK("http://evil")'
    world.student.save()
    make_final(world, world.student, world.offering_cs, "72.00")
    make_final(world, world.student, world.offering_math, "50.00", status=GradeStatus.DRAFT)
    res = client_for(world.registrar).post(reverse("records:report-export"), {"report": "grades"})
    assert res.status_code == 200
    assert res["Content-Type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(res.content.decode())))
    assert len(rows) == 2  # header + the one PUBLISHED grade
    assert rows[1][4].startswith("'=")
    entry = AuditLog.objects.filter(action="report.export").latest("id")
    assert entry.object_id == "1" and entry.object_type == "report.grades"


def test_export_out_of_scope_offering_404_and_bad_input_400(world, client_for):
    client = client_for(world.hod_cs)
    url = reverse("records:report-export")
    assert client.post(url, {"report": "progress", "offering_id": str(world.offering_math.pk)}).status_code == 404
    assert client.post(url, {"report": "nope"}).status_code == 400
    assert client.post(url, {"report": "progress", "offering_id": str(uuid.uuid4())}).status_code == 404


def test_mass_export_raises_security_event(world, client_for, settings, caplog):
    settings.EXPORT_MASS_ROW_THRESHOLD = 0
    make_final(world, world.student, world.offering_cs, "72.00")
    with caplog.at_level("WARNING", logger="securelearn.security"):
        client_for(world.registrar).post(reverse("records:report-export"), {"report": "grades", "inline": True})
    assert any(getattr(r, "event", "") == "export.mass" for r in caplog.records)


def test_inline_export_returns_json(world, client_for):
    make_final(world, world.student, world.offering_cs, "72.00")
    res = client_for(world.registrar).post(reverse("records:report-export"), {"report": "grades", "inline": True})
    assert res.data["row_count"] == 1 and res.data["csv"].startswith("course_code")


@pytest.mark.parametrize("value,expected", [("=1+1", "'=1+1"), ("+x", "'+x"), ("-x", "'-x"), ("@x", "'@x"),
                                            ("\tx", "'\tx"), ("\rx", "'\rx"), ("safe", "safe"), (None, "")])
def test_neutralise_cell(value, expected):
    assert services.neutralise_cell(value) == expected
