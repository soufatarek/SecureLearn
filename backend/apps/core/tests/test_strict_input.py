"""WP1 strict input (D31, SRS M05-02): unknown body keys, unknown/repeated query parameters and typed
path variables are all refused with a 400/404 and never echo the offending value."""

import datetime
import re
import uuid
from decimal import Decimal

import pytest
from django.urls import get_resolver, resolve
from django.urls.resolvers import URLPattern, URLResolver
from django.utils import timezone

from apps.academics.models import Enrolment
from apps.accounts.models import ConsentPurpose, User
from apps.assessment.models import Assignment
from apps.delivery.models import Announcement

pytestmark = pytest.mark.django_db

API = "/api/v1/"


def _fields(response) -> dict:
    return response.json()["error"]["fields"]


# --------------------------------------------------------------------------- body keys
def test_login_rejects_unknown_key(api_client):
    r = api_client.post(API + "auth/login/", {"email": "a@example.org", "password": "x", "zzz": 1}, format="json")
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_grade_patch_rejects_unknown_key(world, client_for):
    inst = client_for(world.instructor_cs)
    enrol = Enrolment.objects.get(user=world.student, offering=world.offering_cs)
    made = inst.post(f"{API}assessment/offerings/{world.offering_cs.pk}/grades/", {
        "enrolment_id": str(enrol.pk), "assessment_type": "FINAL",
        "assessment_id": str(world.offering_cs.pk), "score": "40"})
    assert made.status_code == 201, made.content
    r = inst.patch(f"{API}assessment/grades/{made.json()['id']}/", {"score": "41", "reason": "fix", "zzz": 1},
                   HTTP_IF_MATCH='"1"')
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_assignment_post_rejects_unknown_key(world, client_for):
    r = client_for(world.instructor_cs).post(f"{API}assessment/offerings/{world.offering_cs.pk}/assignments/", {
        "title": "A", "instructions": "B", "due_at": "2030-01-01T00:00:00Z", "max_score": "10", "zzz": 1})
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_announcement_patch_rejects_unknown_key(world, client_for):
    ann = Announcement.objects.create(offering=world.offering_cs, author=world.instructor_cs, body_sanitised="hi")
    r = client_for(world.instructor_cs).patch(f"{API}delivery/announcements/{ann.pk}/",
                                               {"body_sanitised": "ho", "zzz": 1})
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_dsr_post_rejects_unknown_key(world, client_for):
    r = client_for(world.student).post(API + "privacy/dsr/", {"type": "ACCESS", "zzz": 1})
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_grant_post_rejects_unknown_key(world, client_for):
    user = User.objects.create_user(email="grantee@demo.securelearn.invalid", full_name="Grantee")
    r = client_for(world.registrar).post(API + "rbac/grants/", {
        "user_id": str(user.pk), "role": "INSTRUCTOR", "scope_type": "COURSE",
        "scope_id": str(world.offering_cs.pk), "zzz": 1})
    assert r.status_code == 400 and _fields(r)["zzz"] == ["Unknown field."]


def test_unknown_key_error_never_echoes_the_value(api_client):
    r = api_client.post(API + "auth/login/", {"email": "a@example.org", "password": "x", "zzz": "SECRET-VALUE"},
                        format="json")
    assert "SECRET-VALUE" not in r.content.decode()


def test_read_only_key_on_write_is_rejected(world, client_for):
    assignment = Assignment.objects.create(offering=world.offering_cs, title="E", instructions="W",
                                           due_at=timezone.now() + datetime.timedelta(days=3),
                                           max_score=Decimal("50"))
    r = client_for(world.instructor_cs).patch(f"{API}assessment/assignments/{assignment.pk}/",
                                               {"title": "T", "id": str(uuid.uuid4())})
    assert r.status_code == 400 and _fields(r)["id"] == ["Unknown field."]


def test_non_object_body_is_rejected(api_client):
    r = api_client.post(API + "auth/login/", ["a", "b"], format="json")
    assert r.status_code == 400


# --------------------------------------------------------------------------- raw-dict inputs
# quiz answers and marks are {question_id: value} maps, so their keys are data, not field names. The
# services reject ids that are not questions of the quiz. The WebAuthn `credential` dict is deliberately
# NOT strict: it is the browser's PublicKeyCredential JSON and py_webauthn validates its structure.
def _quiz_with_short_question(world):
    from apps.assessment.models import Question, Quiz

    quiz = Quiz.objects.create(offering=world.offering_cs, title="Quiz", time_limit=10)
    question = Question.objects.create(quiz=quiz, type="SHORT", body="Capital?", answer_key={"accepted": ["x"]})
    return quiz, question


def test_unknown_question_id_in_answers_is_rejected(world, client_for):
    quiz, question = _quiz_with_short_question(world)
    student = client_for(world.student)
    assert student.post(f"{API}assessment/quizzes/{quiz.pk}/attempt/").status_code == 201
    url = f"{API}assessment/quizzes/{quiz.pk}/attempt/"
    r = student.patch(url, {"answers": {str(uuid.uuid4()): "x"}})
    assert r.status_code == 400 and _fields(r)["answers"] == ["Unknown question id."]
    assert student.patch(url, {"answers": {str(question.pk): "x"}}).status_code == 200
    assert student.patch(url, {"answers": {}, "zzz": 1}).status_code == 400  # the wrapper is strict too


def test_unknown_question_id_in_marks_is_rejected(world, client_for):
    quiz, question = _quiz_with_short_question(world)
    student = client_for(world.student)
    attempt_id = student.post(f"{API}assessment/quizzes/{quiz.pk}/attempt/").json()["id"]
    assert student.post(f"{API}assessment/quizzes/{quiz.pk}/attempt/submit/", {"answers": {}}).status_code == 200
    inst = client_for(world.instructor_cs)
    url = f"{API}assessment/attempts/{attempt_id}/mark/"
    r = inst.post(url, {str(uuid.uuid4()): 1})
    assert r.status_code == 400 and _fields(r)["marks"] == ["Only SHORT and ESSAY questions of this quiz can be marked."]
    assert inst.post(url, {"not-a-uuid": 1}).status_code == 400
    assert inst.post(url, {str(question.pk): 1}).status_code == 200


# --------------------------------------------------------------------------- query parameters
_UUID = re.compile(r"\[0-9a-fA-F\]\{8\}|\[0-9a-f-\]\{36\}")


def _route_sample(route: str, converters: dict) -> str:
    def sub(m):
        conv = m.group(1) or "str"
        return str(uuid.uuid4()) if conv == "uuid" else "1" if conv == "int" else "x"

    return re.sub(r"<(?:(\w+):)?(\w+)>", sub, route)


def _regex_sample(regex: str) -> str:
    regex = regex.lstrip("^").rstrip("$")

    def sub(m):
        body = m.group(2)
        if _UUID.search(body):
            return str(uuid.uuid4())
        if re.fullmatch(r"[\w|]+", body):
            return body.split("|")[0]
        return "x"

    return re.sub(r"\(\?P<(\w+)>([^()]*)\)", sub, regex)


def _walk(patterns, prefix=""):
    for p in patterns:
        pattern = p.pattern
        text = str(pattern)
        piece = (_route_sample(text, getattr(pattern, "converters", {})) if hasattr(pattern, "_route")
                 else _regex_sample(text))
        if isinstance(p, URLResolver):
            yield from _walk(p.url_patterns, prefix + piece)
        elif isinstance(p, URLPattern):
            yield prefix + piece, p.callback


def _api_get_routes():
    routes = []
    for path, callback in _walk(get_resolver().url_patterns):
        if not path.startswith(API.lstrip("/")):
            continue
        cls = getattr(callback, "cls", None)
        actions = getattr(callback, "actions", None)
        allows_get = ("get" in actions) if actions else (hasattr(cls, "get") if cls else True)
        if allows_get:
            routes.append("/" + path)
    return routes


def test_route_walk_finds_the_api():
    assert len(_api_get_routes()) > 40


@pytest.mark.parametrize("path", _api_get_routes())
def test_unknown_query_parameter_is_rejected_on_every_get_route(api_client, path):
    assert resolve(path)  # the generated URL must be a real route
    r = api_client.get(path, {"zzz": 1})
    assert r.status_code == 400, path
    body = r.json()["error"]
    assert body["code"] == "validation_error" and body["fields"]["zzz"] == ["Unknown query parameter."]


def test_repeated_query_parameter_is_rejected(world, client_for):
    r = client_for(world.instructor_cs).get(
        f"{API}assessment/offerings/{world.offering_cs.pk}/grades/?status=DRAFT&status=PUBLISHED")
    assert r.status_code == 400 and _fields(r)["status"] == ["Repeated query parameter."]


def test_invalid_enum_value_is_a_400_not_ignored(world, client_for):
    r = client_for(world.hod_cs).get(API + "assessment/grades/?status=BOGUS")
    assert r.status_code == 400 and _fields(r)["status"] == ["Invalid value."]
    assert client_for(world.hod_cs).get(API + "assessment/grades/?status=SUBMITTED").status_code == 200


def test_declared_and_pagination_parameters_are_accepted(world, client_for):
    r = client_for(world.hod_cs).get(API + "assessment/grades/?status=SUBMITTED&page=1&page_size=10")
    assert r.status_code == 200


# --------------------------------------------------------------------------- path variables
def test_non_uuid_path_variable_is_404(world, client_for):
    admin = client_for(world.sysadmin)
    assert admin.post(API + "rbac/grants/not-a-uuid/revoke/").status_code == 404
    assert admin.post(API + "rbac/access-review/not-a-uuid/confirm/").status_code == 404
    assert admin.post(API + "rbac/access-review/not-a-uuid/revoke/").status_code == 404


def test_consent_purpose_path_is_an_enum(world, client_for):
    c = client_for(world.student)
    assert c.post(API + "privacy/consents/NOT-A-PURPOSE/withdraw/").status_code == 404
    purpose = ConsentPurpose.values[0]
    assert c.post(API + "privacy/consents/", {"purpose": purpose}).status_code == 201
    assert c.post(API + f"privacy/consents/{purpose}/withdraw/").status_code == 200
