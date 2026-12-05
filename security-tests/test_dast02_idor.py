"""DAST-02: IDOR replay. Student A's file, grade and transcript are replayed with other identities."""

from __future__ import annotations

import datetime
import uuid

import pytest

PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"


def rows(resp):
    body = resp.json()
    return body["results"] if isinstance(body, dict) and "results" in body else body


@pytest.fixture(scope="module")
def world(sessions):
    """Instructor creates an assignment in CS101; student A uploads a PDF and gets a DRAFT grade."""
    student, instructor = sessions("student"), sessions("instructor_cs")
    enrolments = rows(student.get("academics/my/enrolments/"))
    cs = next(e for e in enrolments if e["course_code"].startswith("CS"))
    due = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    created = instructor.post(f"assessment/offerings/{cs['offering_id']}/assignments/", json={
        "title": f"DAST IDOR {uuid.uuid4().hex[:8]}", "instructions": "Synthetic assignment for the DAST suite.",
        "due_at": due, "max_score": "100.00"})
    assert created.status_code == 201, created.text
    assignment_id = created.json()["id"]
    upload = student.post(f"assessment/assignments/{assignment_id}/files/",
                          files={"file": ("dast-work.pdf", PDF, "application/pdf")})
    assert upload.status_code == 201, upload.text
    receipt = upload.json()
    grade = instructor.post(f"assessment/offerings/{cs['offering_id']}/grades/", json={
        "enrolment_id": cs["id"], "assessment_type": "ASSIGNMENT", "assessment_id": assignment_id, "score": "55.00"})
    assert grade.status_code == 201, grade.text
    return {"offering_id": cs["offering_id"], "assignment_id": assignment_id, "file": receipt,
            "grade_id": grade.json()["id"], "student_id": student.user_id}


def test_owner_reads_own_records(sessions, world, tag):
    student = sessions("student")
    tag(student)
    own = student.get(f"assessment/submission-files/{world['file']['id']}/")
    assert own.status_code == 200 and own.json()["sha256"] == world["file"]["sha256"]
    assert student.get("assessment/my/grades/").status_code == 200
    assert student.get("records/my/transcript/").status_code == 200


@pytest.mark.parametrize("attacker", ["student_other", "student_third"])
def test_other_student_cannot_replay(sessions, world, tag, attacker):
    """Other students get 404 or 403, never the data. student_other is enrolled elsewhere; student_third is in the
    same offering but is not the owner."""
    other = sessions(attacker)
    tag(other)
    file_id, grade_id = world["file"]["id"], world["grade_id"]
    version = sessions("instructor_cs").get(f"assessment/grades/{grade_id}/").headers.get("ETag", '"1"')
    attempts = [
        other.get(f"assessment/submission-files/{file_id}/"),
        other.get(f"assessment/submission-files/{file_id}/download/"),
        other.get(f"records/transcripts/{world['student_id']}/"),
        other.patch(f"assessment/grades/{grade_id}/", json={"score": "100.00", "reason": "idor replay"},
                    headers={"If-Match": version}),
    ]
    for resp in attempts:
        assert resp.status_code in (403, 404), (resp.request.method, resp.url, resp.status_code, resp.text[:200])
        assert world["file"]["sha256"] not in resp.text and world["student_id"] not in resp.text
    # the grade was not changed by the attempted PATCH
    after = sessions("instructor_cs").get(f"assessment/grades/{grade_id}/")
    assert after.status_code == 200 and float(after.json()["score"]) == 55.0, after.text[:200]


def test_other_department_instructor_gets_404(sessions, world, tag):
    other = sessions("instructor_math")
    tag(other)
    file_id, assignment_id = world["file"]["id"], world["assignment_id"]
    for path in (f"assessment/submission-files/{file_id}/", f"assessment/submission-files/{file_id}/download/",
                 f"assessment/offerings/{world['offering_id']}/grades/",
                 f"assessment/assignments/{assignment_id}/submissions/",
                 f"assessment/assignments/{assignment_id}/files/"):
        resp = other.get(path)
        assert resp.status_code == 404, (path, resp.status_code, resp.text[:200])
        assert world["file"]["sha256"] not in resp.text and world["student_id"] not in resp.text


def test_hod_positive_control(sessions, world, tag):
    """The head of the owning department can see the file receipt. The download is served only when the scan says
    CLEAN. Without ClamAV (the isolated load-test project starts none) the file stays PENDING and the answer is the
    fail-closed 409, which is the designed behaviour (D34)."""
    hod = sessions("hod_cs")
    tag(hod)
    path = f"assessment/submission-files/{world['file']['id']}/"
    detail = hod.get(path)
    assert detail.status_code == 200 and detail.json()["sha256"] == world["file"]["sha256"]
    download = hod.get(path + "download/")
    if detail.json()["scan_status"] == "CLEAN":
        assert download.status_code == 200 and download.content == PDF
    else:
        assert download.status_code == 409, (detail.json()["scan_status"], download.status_code)
        assert download.content != PDF
