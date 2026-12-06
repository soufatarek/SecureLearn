"""Grade versioning, ETag and If-Match (WP4b, D35)."""

from decimal import Decimal

import pytest

from apps.assessment.models import Grade, GradeHistory
from apps.assessment.services import grading
from apps.assessment.services.errors import PreconditionFailed

from .test_api_assessment import enter, url

pytestmark = pytest.mark.django_db


def _patch(client, gid, score, etag=None, **extra):
    headers = {"HTTP_IF_MATCH": etag} if etag is not None else {}
    return client.patch(url(f"grades/{gid}/"), {"score": score, "reason": "recheck", **extra}, **headers)


@pytest.fixture
def draft(world, client_for):
    inst = client_for(world.instructor_cs)
    return inst, enter(inst, world, "40").json()["id"]


def test_get_returns_grade_and_etag(world, client_for, draft):
    inst, gid = draft
    res = inst.get(url(f"grades/{gid}/"))
    assert res.status_code == 200 and res["ETag"] == '"1"'
    assert res.json()["id"] == gid and res.json()["version"] == 1 and res.json()["score"] == "40.00"
    # same scope rules as the gradebook: other departments get 404, students 403, anonymous 401
    assert client_for(world.instructor_math).get(url(f"grades/{gid}/")).status_code == 404
    assert client_for(world.student).get(url(f"grades/{gid}/")).status_code == 403
    assert client_for(world.hod_cs).get(url(f"grades/{gid}/")).status_code == 200


def test_patch_without_if_match_is_428(draft):
    inst, gid = draft
    res = _patch(inst, gid, "45")
    assert res.status_code == 428 and res.json()["error"]["code"] == "precondition_required"
    assert _patch(inst, gid, "45", etag="*").status_code == 428
    assert Grade.objects.get(pk=gid).score == Decimal("40.00")


def test_stale_version_is_412_and_changes_nothing(draft):
    inst, gid = draft
    res = _patch(inst, gid, "45", etag='"7"')
    assert res.status_code == 412 and res.json()["error"]["code"] == "precondition_failed"
    assert res.json()["error"]["message"] == "This grade was changed by someone else. Reload it and try again."
    grade = Grade.objects.get(pk=gid)
    assert grade.score == Decimal("40.00") and grade.version == 1
    assert GradeHistory.objects.filter(grade=grade).count() == 1  # only the initial entry


def test_correct_version_updates_and_returns_the_next_etag(draft):
    inst, gid = draft
    res = _patch(inst, gid, "45", etag='"1"')
    assert res.status_code == 200 and res["ETag"] == '"2"' and res.json()["version"] == 2
    assert Grade.objects.get(pk=gid).score == Decimal("45.00")
    assert inst.get(url(f"grades/{gid}/"))["ETag"] == '"2"'


def test_two_clients_with_the_same_version_second_gets_412(world, client_for, draft):
    first, gid = draft
    second = client_for(world.instructor_cs)
    assert _patch(first, gid, "45", etag='"1"').status_code == 200
    late = _patch(second, gid, "99", etag='"1"')
    assert late.status_code == 412
    assert Grade.objects.get(pk=gid).score == Decimal("45.00")


def test_version_is_compared_after_the_row_lock(world, draft):
    """The service compares inside the locked transaction: a stale expectation never writes."""
    _, gid = draft
    grading.edit_draft(user=world.instructor_cs, grade_id=gid, reason="a", score=Decimal("41"), expected_version=1)
    with pytest.raises(PreconditionFailed):
        grading.edit_draft(user=world.instructor_cs, grade_id=gid, reason="b", score=Decimal("42"),
                           expected_version=1)
    assert Grade.objects.get(pk=gid).score == Decimal("41.00")


@pytest.mark.parametrize("header", ['W/"1"', 'W/"1", W/"2"', "1", '""', '"abc"', '"1', ",", '"-1"'])
def test_weak_or_malformed_tags_never_match(draft, header):
    inst, gid = draft
    res = _patch(inst, gid, "45", etag=header)
    assert res.status_code == 412, header
    assert Grade.objects.get(pk=gid).score == Decimal("40.00")


def test_any_listed_strong_tag_may_match(draft):
    inst, gid = draft
    assert _patch(inst, gid, "45", etag='"7", "9"').status_code == 412
    assert _patch(inst, gid, "45", etag='W/"1", "7", "1"').status_code == 200  # the current version is in the list
    assert _patch(inst, gid, "46", etag='"9", "2"').status_code == 200  # a later tag in the list matches too


def test_expected_version_is_required_by_the_service(world, draft):
    _, gid = draft
    with pytest.raises(TypeError):
        grading.edit_draft(user=world.instructor_cs, grade_id=gid, reason="a", score=Decimal("41"))


def test_own_record_refusal_comes_before_the_version_check(world, draft):
    """A stale tag must not let a conflicted actor learn the version: the SoD refusal (and its DENIED audit
    row) wins."""
    from apps.academics.models import Enrolment  # noqa: F401
    from apps.assessment.services.errors import SodViolation
    from apps.audit.models import AuditLog

    _, gid = draft
    Grade.objects.filter(pk=gid).update(graded_by=world.instructor_cs)
    own = Grade.objects.get(pk=gid).enrolment.user  # the student whose record this is
    from apps.audit import services as audit_services

    token = audit_services._pending.set([])  # what AuditFlushMiddleware does: DENIED rows survive the rollback
    try:
        with pytest.raises(SodViolation):
            grading.edit_draft(user=own, grade_id=gid, reason="x", score=Decimal("99"), expected_version=77)
        audit_services.flush_pending()
    finally:
        audit_services._pending.reset(token)
    assert AuditLog.objects.filter(action="grade.edit", outcome="DENIED", object_id=str(gid)).exists()
    assert Grade.objects.get(pk=gid).score == Decimal("40.00")


def test_unknown_body_key_still_400_with_a_valid_tag(draft):
    inst, gid = draft
    assert _patch(inst, gid, "45", etag='"1"', zzz=1).status_code == 400


def test_every_transition_increments_the_version(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    gid = enter(inst, world, "70").json()["id"]
    version = lambda: Grade.objects.get(pk=gid).version  # noqa: E731
    assert version() == 1
    assert _patch(inst, gid, "71", etag='"1"').status_code == 200 and version() == 2
    assert inst.post(url(f"grades/{gid}/submit/"), {}).status_code == 200 and version() == 3
    assert hod.post(url(f"grades/{gid}/return/"), {"reason": "check"}).status_code == 200 and version() == 4
    assert inst.post(url(f"grades/{gid}/submit/"), {}).status_code == 200 and version() == 5
    assert hod.post(url(f"grades/{gid}/approve/"), {}).status_code == 200 and version() == 6
    assert inst.post(url(f"grades/{gid}/publish/"), {}).status_code == 200 and version() == 7
    assert inst.post(url("grade-requests/"), {"grade_id": gid, "kind": "CORRECTION", "reason": "typo",
                                              "proposed_score": "80"}).status_code == 201
    rid = inst.get(url("grade-requests/")).json()["results"][0]["id"]
    assert hod.post(url(f"grade-requests/{rid}/decide/"), {"decision": "APPROVED", "note": "ok"}).status_code == 200
    assert version() == 8
    # a published grade answers 409 before any If-Match check, and its version is untouched
    assert _patch(inst, gid, "99", etag='"8"').status_code == 409 and version() == 8


def test_my_grades_expose_the_version(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    gid = enter(inst, world, "70").json()["id"]
    inst.post(url(f"grades/{gid}/submit/"), {})
    hod.post(url(f"grades/{gid}/approve/"), {})
    inst.post(url(f"grades/{gid}/publish/"), {})
    row = client_for(world.student).get(url("my/grades/")).json()["results"][0]
    assert row["version"] == 4
