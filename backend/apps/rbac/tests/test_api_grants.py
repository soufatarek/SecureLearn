import datetime

import pytest
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.academics.models import Faculty
from apps.accounts.models import User
from apps.audit.models import AuditLog, Outcome
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role

pytestmark = pytest.mark.django_db

GRANTS = "/api/v1/rbac/grants/"
REVIEW = "/api/v1/rbac/access-review/"


def _new_user(email="new.person@demo.securelearn.invalid", name="New Person"):
    return User.objects.create_user(email=email, full_name=name)


def _payload(user, role, scope_type, scope_id=None, **extra):
    body = {"user_id": str(user.pk), "role": role, "scope_type": scope_type, **extra}
    if scope_id is not None:
        body["scope_id"] = str(scope_id)
    return body


def _grant(world, user, role, scope_type, scope_id=None, by=None, **kw):
    return grant_role(user=user, role_code=role, scope_type=scope_type, scope_id=scope_id,
                      granted_by=by or world.sysadmin, **kw)


# --------------------------------------------------------------------------- access control
def test_anonymous_gets_401(api_client, world):
    assert api_client.get(GRANTS).status_code == 401
    assert api_client.get("/api/v1/rbac/roles/").status_code == 401
    assert api_client.get(REVIEW).status_code == 401


@pytest.mark.parametrize("who", ["student", "instructor_cs", "student_other"])
def test_non_admin_roles_are_denied(client_for, world, who):
    client = client_for(getattr(world, who))
    assert client.get(GRANTS).status_code == 403
    assert client.get("/api/v1/rbac/roles/").status_code == 403
    assert client.get(REVIEW).status_code == 403
    assert client.post(GRANTS, _payload(world.student, "INSTRUCTOR", "COURSE", world.offering_cs.pk)).status_code == 403


def test_roles_list_contains_permissions(client_for, world):
    data = client_for(world.registrar).get("/api/v1/rbac/roles/").json()
    by_code = {r["code"]: r for r in data}
    assert set(by_code) == {"STUDENT", "INSTRUCTOR", "HOD", "REGISTRAR", "AUDITOR", "SYSADMIN"}
    assert "role.grant" in by_code["REGISTRAR"]["permissions"]


def test_expired_grant_gives_no_access(client_for, world):
    now = timezone.now()
    UserRole.objects.filter(user=world.registrar).update(valid_from=now - datetime.timedelta(days=10),
                                                         valid_to=now - datetime.timedelta(days=1))
    assert client_for(world.registrar).get(GRANTS).status_code == 403


# --------------------------------------------------------------------------- listing and scope
def test_sysadmin_sees_all_grants_hod_only_own_department(client_for, world):
    all_ids = {g["id"] for g in client_for(world.sysadmin).get(GRANTS).json()["results"]}
    assert UserRole.objects.count() == len(all_ids)
    hod_rows = client_for(world.hod_cs).get(GRANTS).json()["results"]
    seen = {(g["role"], g["scope_id"]) for g in hod_rows}
    assert ("INSTRUCTOR", str(world.offering_cs.pk)) in seen
    assert ("HOD", str(world.dept_cs.pk)) in seen
    assert ("INSTRUCTOR", str(world.offering_math.pk)) not in seen
    assert not any(g["role"] in ("REGISTRAR", "SYSADMIN", "STUDENT") for g in hod_rows)


def test_grant_list_filters(client_for, world):
    client = client_for(world.sysadmin)
    rows = client.get(GRANTS, {"role": "INSTRUCTOR"}).json()["results"]
    assert rows and all(r["role"] == "INSTRUCTOR" for r in rows)
    rows = client.get(GRANTS, {"user": str(world.student.pk)}).json()["results"]
    assert {r["user_id"] for r in rows} == {str(world.student.pk)}
    assert client.get(GRANTS, {"role": "NOPE"}).status_code == 400
    assert client.get(GRANTS, {"user": "not-a-uuid"}).status_code == 400
    assert client.get(GRANTS, {"active": "maybe"}).status_code == 400
    old = _grant(world, world.student, "INSTRUCTOR", "COURSE", world.offering_cs.pk,
                 valid_to=timezone.now() + datetime.timedelta(seconds=1))
    UserRole.objects.filter(pk=old.pk).update(valid_from=timezone.now() - datetime.timedelta(days=2),
                                              valid_to=timezone.now() - datetime.timedelta(days=1))
    inactive = client.get(GRANTS, {"active": "false"}).json()["results"]
    assert str(old.pk) in {r["id"] for r in inactive}
    active = client.get(GRANTS, {"active": "true"}).json()["results"]
    assert str(old.pk) not in {r["id"] for r in active}


# --------------------------------------------------------------------------- granting
def test_registrar_grants_instructor_with_term_end_default(client_for, world):
    user = _new_user()
    response = client_for(world.registrar).post(GRANTS, _payload(user, "INSTRUCTOR", "COURSE", world.offering_cs.pk))
    assert response.status_code == 201, response.content
    body = response.json()
    assert body["role"] == "INSTRUCTOR" and body["granted_by_id"] == str(world.registrar.pk)
    expected = datetime.datetime.combine(world.term.end_date, datetime.time(23, 59, 59), tzinfo=datetime.timezone.utc)
    assert datetime.datetime.fromisoformat(body["valid_to"].replace("Z", "+00:00")) == expected
    assert AuditLog.objects.filter(action="role.grant", actor=world.registrar, object_id=body["id"]).exists()


def test_granted_by_is_taken_from_session_not_body(client_for, world):
    user = _new_user()
    body = _payload(user, "INSTRUCTOR", "COURSE", world.offering_cs.pk, granted_by=str(world.sysadmin.pk))
    assert client_for(world.registrar).post(GRANTS, body).status_code == 400  # D31: rejected, not ignored
    del body["granted_by"]
    response = client_for(world.registrar).post(GRANTS, body)
    assert response.status_code == 201
    assert response.json()["granted_by_id"] == str(world.registrar.pk)


def test_instructor_term_end_cannot_be_extended(client_for, world):
    user = _new_user()
    too_late = (timezone.now() + datetime.timedelta(days=3650)).isoformat()
    response = client_for(world.registrar).post(
        GRANTS, _payload(user, "INSTRUCTOR", "COURSE", world.offering_cs.pk, valid_to=too_late))
    assert response.status_code == 400


def test_time_limited_grant_accepts_future_valid_to_and_rejects_past(client_for, world):
    user = _new_user()
    client = client_for(world.sysadmin)
    future = (timezone.now() + datetime.timedelta(days=30)).isoformat()
    ok = client.post(GRANTS, _payload(user, "AUDITOR", "UNIVERSITY", valid_to=future))
    assert ok.status_code == 201 and ok.json()["valid_to"]
    past = (timezone.now() - datetime.timedelta(days=1)).isoformat()
    other = _new_user("other.person@demo.securelearn.invalid")
    assert client.post(GRANTS, _payload(other, "AUDITOR", "UNIVERSITY", valid_to=past)).status_code == 400


def test_self_grant_is_forbidden_in_api_and_db(client_for, world):
    response = client_for(world.registrar).post(
        GRANTS, _payload(world.registrar, "INSTRUCTOR", "COURSE", world.offering_cs.pk))
    assert response.status_code == 403
    assert AuditLog.objects.filter(action="role.grant", outcome=Outcome.DENIED, actor=world.registrar).exists()
    assert not UserRole.objects.filter(user=world.registrar, role__code="INSTRUCTOR").exists()
    # sysadmin cannot self-grant either, even SYSADMIN
    assert client_for(world.sysadmin).post(GRANTS, _payload(world.sysadmin, "AUDITOR", "UNIVERSITY")).status_code == 403
    # DB backstop
    with pytest.raises(IntegrityError), transaction.atomic():
        UserRole.objects.create(user=world.student, role=UserRole.objects.first().role, scope_type="UNIVERSITY",
                                granted_by=world.student)


@pytest.mark.parametrize("role,scope", [("HOD", ScopeType.DEPARTMENT), ("AUDITOR", ScopeType.UNIVERSITY),
                                        ("REGISTRAR", ScopeType.UNIVERSITY), ("SYSADMIN", ScopeType.UNIVERSITY)])
def test_registrar_cannot_grant_privileged_roles(client_for, world, role, scope):
    user = _new_user()
    scope_id = world.dept_cs.pk if scope == ScopeType.DEPARTMENT else None
    assert client_for(world.registrar).post(GRANTS, _payload(user, role, scope, scope_id)).status_code == 403
    assert not UserRole.objects.filter(user=user).exists()


def test_sysadmin_grant_via_api_is_409_two_person(client_for, world):
    user = _new_user()
    response = client_for(world.sysadmin).post(GRANTS, _payload(user, "SYSADMIN", "UNIVERSITY"))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "two_person_required"
    assert not UserRole.objects.filter(user=user).exists()


def test_sysadmin_can_grant_hod(client_for, world):
    user = _new_user()
    response = client_for(world.sysadmin).post(GRANTS, _payload(user, "HOD", "DEPARTMENT", world.dept_math.pk))
    assert response.status_code == 201


def test_hod_grants_instructor_only_in_own_department(client_for, world):
    client = client_for(world.hod_cs)
    ok = client.post(GRANTS, _payload(_new_user(), "INSTRUCTOR", "COURSE", world.offering_cs.pk))
    assert ok.status_code == 201, ok.content
    assert client.post(GRANTS, _payload(_new_user("b@demo.securelearn.invalid"), "INSTRUCTOR", "COURSE",
                                        world.offering_math.pk)).status_code == 403
    assert client.post(GRANTS, _payload(_new_user("c@demo.securelearn.invalid"), "HOD", "DEPARTMENT",
                                        world.dept_cs.pk)).status_code == 403
    assert client.post(GRANTS, _payload(_new_user("d@demo.securelearn.invalid"), "INSTRUCTOR", "DEPARTMENT",
                                        world.dept_math.pk)).status_code == 403


def test_faculty_scoped_registrar_cannot_grant_in_other_faculty(client_for, world):
    other = Faculty.objects.create(name="Faculty of Arts")
    scoped = _new_user("scoped.registrar@demo.securelearn.invalid")
    _grant(world, scoped, "REGISTRAR", "FACULTY", other.pk)
    client = client_for(scoped)
    target = _new_user("target@demo.securelearn.invalid")
    assert client.post(GRANTS, _payload(target, "INSTRUCTOR", "COURSE", world.offering_cs.pk)).status_code == 403
    # and sees none of the other faculty's grants
    rows = client.get(GRANTS).json()["results"]
    assert {r["scope_id"] for r in rows} == {str(other.pk)}  # only its own faculty-scope grant


def test_grant_validation_and_conflicts(client_for, world):
    client = client_for(world.registrar)
    assert client.post(GRANTS, {"role": "INSTRUCTOR"}).status_code == 400
    assert client.post(GRANTS, _payload(world.student, "INSTRUCTOR", "UNIVERSITY")).status_code == 400
    assert client.post(GRANTS, _payload(world.student, "INSTRUCTOR", "COURSE")).status_code == 400
    unknown = _payload(world.student, "INSTRUCTOR", "COURSE", "00000000-0000-4000-8000-000000000000")
    assert client.post(GRANTS, unknown).status_code == 400
    ghost = _payload(world.student, "STUDENT", "UNIVERSITY")
    ghost["user_id"] = "00000000-0000-4000-8000-000000000000"
    assert client.post(GRANTS, ghost).status_code == 400
    dup = _payload(world.instructor_cs, "INSTRUCTOR", "COURSE", world.offering_cs.pk)
    assert client.post(GRANTS, dup).status_code == 409


def test_cannot_grant_to_suspended_user(client_for, world):
    user = _new_user()
    user.status = "SUSPENDED"
    user.save()
    response = client_for(world.registrar).post(GRANTS, _payload(user, "INSTRUCTOR", "COURSE", world.offering_cs.pk))
    assert response.status_code == 400


# --------------------------------------------------------------------------- revoking
def _grant_id(user, role):
    return UserRole.objects.get(user=user, role__code=role).pk


def test_registrar_revokes_instructor_grant_and_it_is_audited(client_for, world):
    gid = _grant_id(world.instructor_cs, "INSTRUCTOR")
    response = client_for(world.registrar).post(f"{GRANTS}{gid}/revoke/")
    assert response.status_code == 200 and response.json()["active"] is False
    assert AuditLog.objects.filter(action="role.revoke", object_id=str(gid)).exists()
    assert client_for(world.registrar).post(f"{GRANTS}{gid}/revoke/").status_code == 409  # already ended


def test_registrar_cannot_revoke_privileged_grants(client_for, world):
    for user, role in [(world.auditor, "AUDITOR"), (world.hod_cs, "HOD"), (world.sysadmin, "SYSADMIN")]:
        gid = _grant_id(user, role)
        assert client_for(world.registrar).post(f"{GRANTS}{gid}/revoke/").status_code == 403
        assert UserRole.objects.get(pk=gid).valid_to is None


def test_hod_revoke_is_scoped_out_of_scope_is_404(client_for, world):
    cs, math = _grant_id(world.instructor_cs, "INSTRUCTOR"), _grant_id(world.instructor_math, "INSTRUCTOR")
    client = client_for(world.hod_cs)
    assert client.post(f"{GRANTS}{math}/revoke/").status_code == 404
    assert client.post(f"{GRANTS}{cs}/revoke/").status_code == 200
    assert client.post(f"{GRANTS}not-a-uuid/revoke/").status_code == 404


def test_student_cannot_revoke(client_for, world):
    gid = _grant_id(world.instructor_cs, "INSTRUCTOR")
    assert client_for(world.student).post(f"{GRANTS}{gid}/revoke/").status_code == 403


def test_last_active_sysadmin_cannot_be_revoked(client_for, world):
    # a second sysadmin revokes the first; then the last one is protected
    second = _new_user("second.admin@demo.securelearn.invalid")
    UserRole.objects.create(user=second, role=UserRole.objects.get(user=world.sysadmin).role,
                            scope_type="UNIVERSITY", granted_by=None)
    first_gid = _grant_id(world.sysadmin, "SYSADMIN")
    second_gid = _grant_id(second, "SYSADMIN")
    assert client_for(second).post(f"{GRANTS}{first_gid}/revoke/").status_code == 200
    response = client_for(second).post(f"{GRANTS}{second_gid}/revoke/")
    assert response.status_code == 409
    assert UserRole.objects.get(pk=second_gid).valid_to is None


# --------------------------------------------------------------------------- access review
def test_review_requires_review_permission(client_for, world):
    assert client_for(world.registrar).get(REVIEW).status_code == 403
    assert client_for(world.auditor).get(REVIEW).status_code == 403


def test_review_lists_scope_flags_and_confirm(client_for, world):
    client = client_for(world.hod_cs)
    rows = client.get(REVIEW).json()["results"]
    row = next(r for r in rows if r["role"] == "INSTRUCTOR")
    assert row["scope_id"] == str(world.offering_cs.pk)
    assert row["unreviewed"] is True and row["last_reviewed_at"] is None
    assert not any(r["scope_id"] == str(world.offering_math.pk) for r in rows)
    own = next(r for r in rows if r["role"] == "HOD")
    assert own["is_own"] is True

    assert client.post(f"{REVIEW}{row['id']}/confirm/").status_code == 200
    again = next(r for r in client.get(REVIEW).json()["results"] if r["id"] == row["id"])
    assert again["unreviewed"] is False and again["last_reviewed_at"]
    assert AuditLog.objects.filter(action="role.review.confirm", object_id=row["id"],
                                   actor=world.hod_cs).exists()


def test_review_cannot_confirm_own_or_out_of_scope(client_for, world):
    client = client_for(world.hod_cs)
    own = _grant_id(world.hod_cs, "HOD")
    assert client.post(f"{REVIEW}{own}/confirm/").status_code == 403
    math = _grant_id(world.instructor_math, "INSTRUCTOR")
    assert client.post(f"{REVIEW}{math}/confirm/").status_code == 404
    assert client.post(f"{REVIEW}{math}/revoke/").status_code == 404


def test_review_flags_expired_and_no_expiry(client_for, world):
    client = client_for(world.sysadmin)
    expired = _grant(world, world.student, "INSTRUCTOR", "COURSE", world.offering_cs.pk,
                     valid_to=timezone.now() + datetime.timedelta(seconds=1))
    UserRole.objects.filter(pk=expired.pk).update(valid_from=timezone.now() - datetime.timedelta(days=5),
                                                  valid_to=timezone.now() - datetime.timedelta(days=1))
    default = {r["id"] for r in client.get(REVIEW, {"page_size": 100}).json()["results"]}
    assert str(expired.pk) not in default
    rows = {r["id"]: r for r in client.get(REVIEW, {"include_expired": "true", "page_size": 100}).json()["results"]}
    assert rows[str(expired.pk)]["expired"] is True and rows[str(expired.pk)]["unreviewed"] is False
    assert rows[str(_grant_id(world.auditor, "AUDITOR"))]["no_expiry"] is True
    assert client.post(f"{REVIEW}{expired.pk}/confirm/").status_code == 409


def test_review_revoke_ends_grant_and_audits(client_for, world):
    gid = _grant_id(world.instructor_cs, "INSTRUCTOR")
    assert client_for(world.hod_cs).post(f"{REVIEW}{gid}/revoke/").status_code == 200
    assert UserRole.objects.get(pk=gid).valid_to is not None
    assert AuditLog.objects.filter(action="role.review.revoke", object_id=str(gid)).exists()


def test_hod_cannot_revoke_non_instructor_through_review(client_for, world):
    # SYSADMIN grants HOD in cs to a second user; the HoD may confirm but not revoke it
    other = _new_user("deputy@demo.securelearn.invalid")
    grant = _grant(world, other, "HOD", "DEPARTMENT", world.dept_cs.pk)
    client = client_for(world.hod_cs)
    assert client.post(f"{REVIEW}{grant.pk}/revoke/").status_code == 403
    assert client.post(f"{REVIEW}{grant.pk}/confirm/").status_code == 200


# --------------------------------------------------------------------------- MFA
def test_sysadmin_operations_require_mfa(client_for, world, settings):
    settings.MFA_REQUIRED_FOR_STAFF = True
    client = client_for(world.sysadmin)
    response = client.get(GRANTS)
    assert response.status_code == 403 and response.json()["error"]["code"] == "mfa_required"
    world.sysadmin.mfa_enabled = True
    world.sysadmin.save()
    assert client_for(world.sysadmin).get(GRANTS).status_code == 200
