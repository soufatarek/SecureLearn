import datetime
import uuid

import pytest
from django.utils import timezone

from apps.academics.models import (Course, CourseOffering, Department, Enrolment, Faculty, OfferingStatus, Term)
from apps.accounts.models import User
from apps.audit.models import AuditLog
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role

pytestmark = pytest.mark.django_db

BASE = "/api/v1/academics/"


@pytest.fixture
def other(world):
    """A second faculty/department/course/offering outside the demo faculty."""
    faculty = Faculty.objects.create(name="Faculty of Arts")
    dept = Department.objects.create(faculty=faculty, name="History")
    course = Course.objects.create(department=dept, code="HI101", title="Medieval History", credits=15)
    offering = CourseOffering.objects.create(course=course, term=world.term, section="A", status=OfferingStatus.OPEN)
    return type("Other", (), {"faculty": faculty, "dept": dept, "course": course, "offering": offering})


@pytest.fixture
def faculty_registrar(world):
    user = User.objects.create_user(email="freg@demo.securelearn.invalid", password=None, full_name="Faculty Reg")
    grant_role(user=user, role_code="REGISTRAR", scope_type=ScopeType.FACULTY, scope_id=world.faculty.pk,
               granted_by=world.sysadmin)
    return user


@pytest.fixture
def new_student(world):
    user = User.objects.create_user(email="new@demo.securelearn.invalid", password=None, full_name="New Student")
    grant_role(user=user, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=world.registrar)
    return user


@pytest.fixture
def new_staff(world):
    return User.objects.create_user(email="staff@demo.securelearn.invalid", password=None, full_name="New Staff")


# ------------------------------------------------------------------ public catalogue
def test_catalogue_is_public_and_exposes_only_public_fields(api_client, world):
    CourseOffering.objects.create(course=world.course_cs, term=world.term, section="Z", status=OfferingStatus.DRAFT)
    response = api_client.get(BASE + "public/catalogue/")
    assert response.status_code == 200
    rows = response.json()["results"]
    assert {r["section"] for r in rows} == {"A"}  # DRAFT hidden
    assert set(rows[0]) == {"id", "course_code", "course_title", "credits", "department", "term", "section"}
    assert "coordinator" not in str(rows)


# ------------------------------------------------------------------ authn / authz basics
@pytest.mark.parametrize("path", ["faculties/", "departments/", "programmes/", "terms/", "courses/", "offerings/",
                                  "my/enrolments/"])
def test_anonymous_gets_401(api_client, world, path):
    assert api_client.get(BASE + path).status_code == 401


def test_reference_data_readable_by_any_signed_in_user(client_for, world):
    client = client_for(world.student)
    assert client.get(BASE + "faculties/").status_code == 200
    assert client.get(BASE + "courses/").json()["count"] == 2
    assert client.get(f"{BASE}courses/?department={world.dept_cs.pk}").json()["count"] == 1
    assert client.get(BASE + "courses/?department=not-a-uuid").status_code == 400


def test_student_cannot_write_structure(client_for, world):
    client = client_for(world.student)
    assert client.post(BASE + "faculties/", {"name": "X"}).status_code == 403
    assert client.patch(f"{BASE}courses/{world.course_cs.pk}/", {"title": "Hacked"}).status_code == 403
    assert client.post(BASE + "offerings/", {"course": str(world.course_cs.pk), "term": str(world.term.pk),
                                              "section": "B"}).status_code == 403


def test_no_delete_or_put(client_for, world):
    client = client_for(world.registrar)
    assert client.delete(f"{BASE}courses/{world.course_cs.pk}/").status_code in (403, 405)
    assert client.put(f"{BASE}courses/{world.course_cs.pk}/", {}).status_code in (403, 405)
    assert Course.objects.filter(pk=world.course_cs.pk).exists()


# ------------------------------------------------------------------ structure CRUD
def test_registrar_creates_and_updates_structure_with_audit(client_for, world):
    client = client_for(world.registrar)
    r = client.post(BASE + "faculties/", {"name": "Faculty of Law"})
    assert r.status_code == 201
    fid = r.json()["id"]
    r = client.post(BASE + "departments/", {"faculty": fid, "name": "Public Law"})
    assert r.status_code == 201
    did = r.json()["id"]
    r = client.post(BASE + "programmes/", {"department": did, "name": "LLB", "level": "UNDERGRADUATE",
                                           "credits": 360})
    assert r.status_code == 201
    r = client.post(BASE + "courses/", {"department": did, "code": "LW100", "title": "Intro Law", "credits": 20})
    assert r.status_code == 201
    cid = r.json()["id"]
    assert client.patch(f"{BASE}courses/{cid}/", {"title": "Intro to Law"}).json()["title"] == "Intro to Law"
    r = client.post(BASE + "terms/", {"name": "Spring", "start_date": "2030-01-01", "end_date": "2030-05-01"})
    assert r.status_code == 201 and r.json()["is_current"] is False
    actions = set(AuditLog.objects.filter(actor=world.registrar).values_list("action", flat=True))
    assert {"faculty.create", "department.create", "programme.create", "course.create", "course.update",
            "term.create"} <= actions


def test_constraint_violations_are_400(client_for, world):
    client = client_for(world.registrar)
    assert client.post(BASE + "faculties/", {"name": world.faculty.name}).status_code == 400  # unique
    assert client.post(BASE + "courses/", {"department": str(world.dept_cs.pk), "code": "CS101", "title": "Dup",
                                           "credits": 10}).status_code == 400
    assert client.post(BASE + "courses/", {"department": str(world.dept_cs.pk), "code": "CS999", "title": "Zero",
                                           "credits": 0}).status_code == 400
    assert client.post(BASE + "departments/", {"faculty": str(world.faculty.pk),
                                               "name": world.dept_cs.name}).status_code == 400
    assert client.post(BASE + "programmes/", {"department": str(world.dept_cs.pk), "name": "P", "level": "BAD",
                                              "credits": 10}).status_code == 400
    assert client.post(BASE + "terms/", {"name": "Bad", "start_date": "2030-05-01",
                                         "end_date": "2030-01-01"}).status_code == 400
    assert client.post(BASE + "courses/", {"department": str(uuid.uuid4()), "code": "X1", "title": "T",
                                           "credits": 10}).status_code == 400


def test_parent_cannot_be_changed(client_for, world):
    client = client_for(world.registrar)
    r = client.patch(f"{BASE}courses/{world.course_cs.pk}/", {"department": str(world.dept_math.pk)})
    assert r.status_code == 400


def test_is_current_not_writable_but_make_current_switches_atomically(client_for, world):
    client = client_for(world.registrar)
    new = Term.objects.create(name="Next", start_date=timezone.now().date() + datetime.timedelta(days=100),
                              end_date=timezone.now().date() + datetime.timedelta(days=200))
    client.patch(f"{BASE}terms/{new.pk}/", {"is_current": True})
    new.refresh_from_db()
    assert new.is_current is False
    assert client.post(f"{BASE}terms/{new.pk}/make-current/").status_code == 200
    new.refresh_from_db()
    world.term.refresh_from_db()
    assert new.is_current and not world.term.is_current
    assert Term.objects.filter(is_current=True).count() == 1


def test_faculty_scoped_registrar_limited_to_own_faculty(client_for, world, other, faculty_registrar):
    client = client_for(faculty_registrar)
    # inside own faculty
    assert client.post(BASE + "courses/", {"department": str(world.dept_cs.pk), "code": "CS777", "title": "ok",
                                           "credits": 10}).status_code == 201
    # another faculty: create refused, update 404 (out of scope)
    assert client.post(BASE + "courses/", {"department": str(other.dept.pk), "code": "HI777", "title": "no",
                                           "credits": 10}).status_code == 403
    assert client.patch(f"{BASE}courses/{other.course.pk}/", {"title": "x"}).status_code == 404
    assert client.patch(f"{BASE}faculties/{other.faculty.pk}/", {"name": "x"}).status_code == 404
    # university-level resources are out of reach
    assert client.post(BASE + "faculties/", {"name": "New fac"}).status_code == 403
    assert client.post(BASE + "terms/", {"name": "T", "start_date": "2031-01-01",
                                         "end_date": "2031-05-01"}).status_code == 403
    assert client.post(BASE + "offerings/", {"course": str(other.course.pk), "term": str(world.term.pk),
                                             "section": "B"}).status_code == 403
    # denial is audited
    assert AuditLog.objects.filter(actor=faculty_registrar, action__startswith="authz.denied").exists()


def test_hod_cannot_write_structure(client_for, world):
    client = client_for(world.hod_cs)
    assert client.post(BASE + "courses/", {"department": str(world.dept_cs.pk), "code": "CS555", "title": "t",
                                           "credits": 10}).status_code == 403


# ------------------------------------------------------------------ offerings
def test_offering_list_scoping(client_for, world, other):
    ids = lambda user: {o["id"] for o in client_for(user).get(BASE + "offerings/").json()["results"]}  # noqa: E731
    assert ids(world.registrar) == {str(world.offering_cs.pk), str(world.offering_math.pk), str(other.offering.pk)}
    assert ids(world.hod_cs) == {str(world.offering_cs.pk)}
    assert ids(world.instructor_math) == {str(world.offering_math.pk)}
    assert client_for(world.student).get(BASE + "offerings/").status_code == 403
    assert client_for(world.auditor).get(BASE + "offerings/").status_code == 403


def test_offering_idor_returns_404(client_for, world):
    hod = client_for(world.hod_cs)
    assert hod.get(f"{BASE}offerings/{world.offering_cs.pk}/").status_code == 200
    assert hod.get(f"{BASE}offerings/{world.offering_math.pk}/").status_code == 404
    instructor = client_for(world.instructor_cs)
    assert instructor.get(f"{BASE}offerings/{world.offering_math.pk}/").status_code == 404
    assert instructor.get(f"{BASE}offerings/{uuid.uuid4()}/").status_code == 404
    assert instructor.get(f"{BASE}offerings/not-a-uuid/").status_code == 404


def test_offering_filters(client_for, world):
    client = client_for(world.registrar)
    assert client.get(f"{BASE}offerings/?course={world.course_cs.pk}").json()["count"] == 1
    assert client.get(f"{BASE}offerings/?term={world.term.pk}&status=OPEN").json()["count"] == 2
    assert client.get(BASE + "offerings/?status=DRAFT").json()["count"] == 0
    assert client.get(BASE + "offerings/?status=NOPE").status_code == 400


def test_offering_lifecycle(client_for, world):
    client = client_for(world.registrar)
    r = client.post(BASE + "offerings/", {"course": str(world.course_cs.pk), "term": str(world.term.pk),
                                          "section": "B", "status": "OPEN"})
    assert r.status_code == 400  # must start as DRAFT
    r = client.post(BASE + "offerings/", {"course": str(world.course_cs.pk), "term": str(world.term.pk),
                                          "section": "B"})
    assert r.status_code == 201 and r.json()["status"] == "DRAFT"
    url = f"{BASE}offerings/{r.json()['id']}/"
    assert client.patch(url, {"status": "CLOSED"}).status_code == 409  # skip OPEN
    assert client.patch(url, {"status": "OPEN"}).status_code == 200
    assert client.patch(url, {"status": "DRAFT"}).status_code == 409
    assert client.patch(url, {"status": "CLOSED"}).status_code == 200
    assert client.patch(url, {"status": "OPEN"}).status_code == 200  # reopen allowed
    assert client.patch(url, {"status": "CLOSED"}).status_code == 200
    assert client.patch(url, {"status": "ARCHIVED"}).status_code == 200
    assert client.patch(url, {"status": "OPEN"}).status_code == 409
    assert AuditLog.objects.filter(action="offering.status").count() == 5


def test_duplicate_offering_section_rejected(client_for, world):
    client = client_for(world.registrar)
    r = client.post(BASE + "offerings/", {"course": str(world.course_cs.pk), "term": str(world.term.pk),
                                          "section": "A"})
    assert r.status_code == 400


def test_hod_and_instructor_cannot_manage_offerings(client_for, world):
    for user in (world.hod_cs, world.instructor_cs):
        client = client_for(user)
        assert client.post(BASE + "offerings/", {"course": str(world.course_cs.pk), "term": str(world.term.pk),
                                                 "section": "Q"}).status_code == 403
        assert client.patch(f"{BASE}offerings/{world.offering_cs.pk}/", {"status": "CLOSED"}).status_code == 403


# ------------------------------------------------------------------ enrolments
def test_roster_scoping_and_no_email(client_for, world):
    r = client_for(world.instructor_cs).get(f"{BASE}offerings/{world.offering_cs.pk}/enrolments/")
    assert r.status_code == 200
    rows = r.json()["results"]
    assert {row["user_id"] for row in rows} == {str(world.student.pk), str(world.instructor_cs.pk)}
    assert all("email" not in row for row in rows)
    # IDOR: another offering's roster
    assert client_for(world.instructor_cs).get(f"{BASE}offerings/{world.offering_math.pk}/enrolments/").status_code == 404
    assert client_for(world.hod_cs).get(f"{BASE}offerings/{world.offering_math.pk}/enrolments/").status_code == 404
    assert client_for(world.hod_cs).get(f"{BASE}offerings/{world.offering_cs.pk}/enrolments/").status_code == 200
    assert client_for(world.student).get(f"{BASE}offerings/{world.offering_cs.pk}/enrolments/").status_code == 403


def test_enrol_student_rules(client_for, world, new_student, new_staff):
    client = client_for(world.registrar)
    url = f"{BASE}offerings/{world.offering_cs.pk}/enrolments/"
    r = client.post(url, {"user_id": str(new_student.pk)})
    assert r.status_code == 201 and r.json()["role_in_course"] == "STUDENT"
    eid = r.json()["id"]
    assert client.post(url, {"user_id": str(new_student.pk)}).status_code == 200  # idempotent
    assert Enrolment.objects.filter(user=new_student, offering=world.offering_cs).count() == 1
    # no STUDENT grant -> 400; unknown user -> 400
    assert client.post(url, {"user_id": str(new_staff.pk)}).status_code == 400
    assert client.post(url, {"user_id": str(uuid.uuid4())}).status_code == 400
    assert client.post(url, {}).status_code == 400
    # withdraw then re-enrol reactivates
    assert client.patch(f"{BASE}enrolments/{eid}/", {"status": "WITHDRAWN"}).status_code == 200
    r = client.post(url, {"user_id": str(new_student.pk)})
    assert r.status_code == 200 and r.json()["status"] == "ACTIVE"
    assert AuditLog.objects.filter(action="enrolment.create").exists()


def test_enrol_blocked_when_offering_closed_and_for_instructor_row(client_for, world, new_student):
    client = client_for(world.registrar)
    world.offering_cs.status = OfferingStatus.CLOSED
    world.offering_cs.save()
    url = f"{BASE}offerings/{world.offering_cs.pk}/enrolments/"
    assert client.post(url, {"user_id": str(new_student.pk)}).status_code == 409
    world.offering_cs.status = OfferingStatus.OPEN
    world.offering_cs.save()
    # an instructor with a STUDENT grant too still cannot be enrolled as student on the same offering
    grant_role(user=world.instructor_cs, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY,
               granted_by=world.registrar)
    assert client.post(url, {"user_id": str(world.instructor_cs.pk)}).status_code == 409


def test_enrolment_manage_denied_for_non_registrar_and_out_of_scope(client_for, world, other, faculty_registrar,
                                                                    new_student):
    for user in (world.hod_cs, world.instructor_cs, world.student):
        r = client_for(user).post(f"{BASE}offerings/{world.offering_cs.pk}/enrolments/",
                                  {"user_id": str(new_student.pk)})
        assert r.status_code == 403
    r = client_for(faculty_registrar).post(f"{BASE}offerings/{other.offering.pk}/enrolments/",
                                           {"user_id": str(new_student.pk)})
    assert r.status_code == 404


def test_enrolment_patch_idor_and_rules(client_for, world, other, faculty_registrar):
    enrolment = Enrolment.objects.get(user=world.student, offering=world.offering_cs)
    # out-of-scope enrolment: 404 for a faculty registrar of another faculty
    outsider = User.objects.create_user(email="o@demo.securelearn.invalid", password=None, full_name="Outsider")
    other_fac = other.faculty
    grant_role(user=outsider, role_code="REGISTRAR", scope_type=ScopeType.FACULTY, scope_id=other_fac.pk,
               granted_by=world.sysadmin)
    assert client_for(outsider).patch(f"{BASE}enrolments/{enrolment.pk}/", {"status": "WITHDRAWN"}).status_code == 404
    # invalid status
    reg = client_for(world.registrar)
    assert reg.patch(f"{BASE}enrolments/{enrolment.pk}/", {"status": "ACTIVE"}).status_code == 400
    assert reg.patch(f"{BASE}enrolments/{enrolment.pk}/", {"status": "COMPLETED"}).status_code == 200
    assert reg.patch(f"{BASE}enrolments/{enrolment.pk}/", {"status": "WITHDRAWN"}).status_code == 409
    # instructor roster rows are not editable here
    row = Enrolment.objects.get(user=world.instructor_cs, offering=world.offering_cs)
    assert reg.patch(f"{BASE}enrolments/{row.pk}/", {"status": "WITHDRAWN"}).status_code == 409
    # HoD / student cannot
    assert client_for(world.hod_cs).patch(f"{BASE}enrolments/{enrolment.pk}/",
                                          {"status": "WITHDRAWN"}).status_code == 403
    assert client_for(world.student).patch(f"{BASE}enrolments/{enrolment.pk}/",
                                           {"status": "WITHDRAWN"}).status_code == 403
    assert reg.patch(f"{BASE}enrolments/{uuid.uuid4()}/", {"status": "WITHDRAWN"}).status_code == 404


def test_my_enrolments_only_own(client_for, world):
    r = client_for(world.student_other).get(BASE + "my/enrolments/")
    assert r.status_code == 200
    rows = r.json()["results"]
    assert [row["offering_id"] for row in rows] == [str(world.offering_math.pk)]
    assert set(rows[0]) >= {"course_code", "course_title", "term_name", "status"}
    assert client_for(world.student).get(BASE + "my/enrolments/").json()["count"] == 2
    assert client_for(world.hod_cs).get(BASE + "my/enrolments/").status_code == 403


# ------------------------------------------------------------------ instructors
def test_hod_assigns_instructor_atomically_with_term_expiry(client_for, world, new_staff):
    client = client_for(world.hod_cs)
    url = f"{BASE}offerings/{world.offering_cs.pk}/instructors/"
    r = client.post(url, {"user_id": str(new_staff.pk)})
    assert r.status_code == 201
    grant = UserRole.objects.get(user=new_staff, role__code="INSTRUCTOR", scope_id=world.offering_cs.pk)
    assert grant.scope_type == "COURSE" and grant.granted_by_id == world.hod_cs.pk
    assert grant.valid_to.date() == world.term.end_date and grant.valid_to.hour == 23 and grant.valid_to.minute == 59
    roster = Enrolment.objects.get(user=new_staff, offering=world.offering_cs)
    assert roster.role_in_course == "INSTRUCTOR" and roster.status == "ACTIVE"
    assert client.post(url, {"user_id": str(new_staff.pk)}).status_code == 409  # already
    listing = client.get(url).json()["results"]
    assert str(new_staff.pk) in {row["user_id"] for row in listing}
    assert AuditLog.objects.filter(action="instructor.assign", actor=world.hod_cs).exists()
    assert AuditLog.objects.filter(action="role.grant", actor=world.hod_cs).exists()
    # the new instructor can now see the offering
    assert client_for(new_staff).get(f"{BASE}offerings/{world.offering_cs.pk}/").status_code == 200


def test_hod_cannot_assign_outside_department(client_for, world, new_staff):
    client = client_for(world.hod_cs)
    url = f"{BASE}offerings/{world.offering_math.pk}/instructors/"
    assert client.post(url, {"user_id": str(new_staff.pk)}).status_code == 404
    assert client.get(url).status_code == 404
    assert client.delete(f"{url}{world.instructor_math.pk}/").status_code == 404
    assert not UserRole.objects.filter(user=new_staff).exists()


def test_registrar_assigns_and_unassigns_instructor(client_for, world, new_staff):
    client = client_for(world.registrar)
    url = f"{BASE}offerings/{world.offering_math.pk}/instructors/"
    assert client.post(url, {"user_id": str(new_staff.pk)}).status_code == 201
    assert client.delete(f"{url}{new_staff.pk}/").status_code == 204
    assert not UserRole.objects.filter(user=new_staff, scope_id=world.offering_math.pk,
                                       valid_to__gt=timezone.now()).exists()
    assert Enrolment.objects.get(user=new_staff, offering=world.offering_math).status == "WITHDRAWN"
    assert client.delete(f"{url}{new_staff.pk}/").status_code == 404  # nothing left to revoke
    assert client.post(url, {"user_id": str(new_staff.pk)}).status_code == 201  # can come back
    assert Enrolment.objects.get(user=new_staff, offering=world.offering_math).status == "ACTIVE"


def test_assign_instructor_rules(client_for, world, new_student, new_staff):
    reg = client_for(world.registrar)
    url = f"{BASE}offerings/{world.offering_cs.pk}/instructors/"
    # student on the roster cannot be made instructor of the same offering
    assert reg.post(url, {"user_id": str(world.student.pk)}).status_code == 409
    assert reg.post(url, {"user_id": str(uuid.uuid4())}).status_code == 400
    assert reg.post(url, {}).status_code == 400
    # no self grant
    assert client_for(world.registrar).post(url, {"user_id": str(world.registrar.pk)}).status_code == 403
    # term already ended
    ended = Term.objects.create(name="Old", start_date=datetime.date(2020, 1, 1), end_date=datetime.date(2020, 5, 1))
    old_offering = CourseOffering.objects.create(course=world.course_cs, term=ended, section="A")
    r = reg.post(f"{BASE}offerings/{old_offering.pk}/instructors/", {"user_id": str(new_staff.pk)})
    assert r.status_code == 409
    assert not UserRole.objects.filter(user=new_staff).exists()
    # archived offering
    world.offering_cs.status = OfferingStatus.ARCHIVED
    world.offering_cs.save()
    assert reg.post(url, {"user_id": str(new_staff.pk)}).status_code == 409


def test_assign_rolls_back_when_grant_refused(client_for, world):
    """Self-assignment by a HoD is refused by grant_role: no roster row may be left behind."""
    r = client_for(world.hod_cs).post(f"{BASE}offerings/{world.offering_cs.pk}/instructors/",
                                      {"user_id": str(world.hod_cs.pk)})
    assert r.status_code == 403
    assert not Enrolment.objects.filter(user=world.hod_cs).exists()


def test_instructor_and_student_cannot_assign(client_for, world, new_staff):
    for user in (world.instructor_cs, world.student, world.auditor, world.sysadmin):
        r = client_for(user).post(f"{BASE}offerings/{world.offering_cs.pk}/instructors/",
                                  {"user_id": str(new_staff.pk)})
        assert r.status_code in (403, 404)
    assert not UserRole.objects.filter(user=new_staff).exists()


def test_instructor_listing_visible_to_instructor_scope_only(client_for, world):
    r = client_for(world.instructor_cs).get(f"{BASE}offerings/{world.offering_cs.pk}/instructors/")
    assert r.status_code == 200
    assert [row["user_id"] for row in r.json()["results"]] == [str(world.instructor_cs.pk)]
    assert client_for(world.instructor_cs).get(
        f"{BASE}offerings/{world.offering_math.pk}/instructors/").status_code == 404
    assert client_for(world.student).get(f"{BASE}offerings/{world.offering_cs.pk}/instructors/").status_code == 403


def test_writes_require_csrf(csrf_client, world):
    from apps.core.testing import login

    login(csrf_client, world.registrar)
    assert csrf_client.post(BASE + "faculties/", {"name": "NoCSRF"}).status_code == 403
