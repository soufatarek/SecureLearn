"""WP4 API tests: content delivery, announcements, forum, messages, attendance."""

import datetime

import pytest
from django.utils import timezone

from apps.academics.models import Enrolment
from apps.audit.models import AuditLog
from apps.delivery.models import Announcement, ContentItem, ForumPost, Message, Module

B = "/api/v1/delivery"
XSS = '<p onclick="x()">hi</p><script>alert(1)</script><img src=x onerror=alert(1)><a href="javascript:alert(1)">l</a>'


def assert_clean(text):
    low = text.lower()
    for bad in ("<script", "onerror", "onclick", "javascript:", "<img"):
        assert bad not in low


@pytest.fixture
def mod(world):
    return Module.objects.create(offering=world.offering_cs, title="Week 1", published=True)


@pytest.fixture
def draft(world):
    return Module.objects.create(offering=world.offering_cs, title="Draft", published=False)


# ---------------------------------------------------------------- authentication / roles
def test_anonymous_gets_401(world, api_client):
    for path in (f"/offerings/{world.offering_cs.pk}/modules/", "/messages/",
                 f"/offerings/{world.offering_cs.pk}/forum/", f"/offerings/{world.offering_cs.pk}/attendance/"):
        assert api_client.get(B + path).status_code == 401


def test_public_announcements_need_no_login(world, api_client):
    Announcement.objects.create(author=world.registrar, body_sanitised="<p>Open day</p>")
    Announcement.objects.create(offering=world.offering_cs, author=world.instructor_cs, body_sanitised="<p>Private</p>")
    res = api_client.get(B + "/public/announcements/")
    assert res.status_code == 200
    assert [r["body_sanitised"] for r in res.json()["results"]] == ["<p>Open day</p>"]
    assert set(res.json()["results"][0]) == {"id", "body_sanitised", "created_at"}


def test_public_announcement_manage_registrar_only(world, client_for):
    for user in (world.student, world.instructor_cs, world.hod_cs):
        assert client_for(user).post(B + "/announcements/public/", {"body_sanitised": "x"}).status_code == 403
    res = client_for(world.registrar).post(B + "/announcements/public/", {"body_sanitised": XSS})
    assert res.status_code == 201
    assert_clean(res.json()["body_sanitised"])
    assert Announcement.objects.get(pk=res.json()["id"]).author == world.registrar
    assert AuditLog.objects.filter(action="announcement.create_public").exists()


def test_public_announcement_patch_delete_does_not_touch_course_announcements(world, client_for):
    course = Announcement.objects.create(offering=world.offering_cs, author=world.instructor_cs, body_sanitised="x")
    c = client_for(world.registrar)
    assert c.patch(f"{B}/announcements/public/{course.pk}/", {"body_sanitised": "y"}).status_code == 404
    assert c.delete(f"{B}/announcements/public/{course.pk}/").status_code == 404
    pub = Announcement.objects.create(author=world.registrar, body_sanitised="p")
    assert c.patch(f"{B}/announcements/public/{pub.pk}/", {"body_sanitised": "q"}).status_code == 200
    assert c.delete(f"{B}/announcements/public/{pub.pk}/").status_code == 204


# ---------------------------------------------------------------- modules
def test_student_cannot_see_unpublished_modules(world, client_for, mod, draft):
    res = client_for(world.student).get(f"{B}/offerings/{world.offering_cs.pk}/modules/")
    assert res.status_code == 200
    titles = [m["title"] for m in res.json()["results"]]
    assert titles == ["Week 1"]
    staff = client_for(world.instructor_cs).get(f"{B}/offerings/{world.offering_cs.pk}/modules/")
    assert {m["title"] for m in staff.json()["results"]} == {"Week 1", "Draft"}


def test_student_cannot_list_items_of_unpublished_module(world, client_for, draft):
    ContentItem.objects.create(module=draft, type="PAGE", title="t", body_html_sanitised="<p>x</p>")
    assert client_for(world.student).get(f"{B}/modules/{draft.pk}/items/").status_code == 404
    assert client_for(world.instructor_cs).get(f"{B}/modules/{draft.pk}/items/").status_code == 200


def test_modules_include_items(world, client_for, mod):
    ContentItem.objects.create(module=mod, type="LINK", title="Docs", url="https://example.org/a")
    res = client_for(world.student).get(f"{B}/offerings/{world.offering_cs.pk}/modules/")
    assert res.json()["results"][0]["items"][0]["title"] == "Docs"


def test_out_of_course_access_is_404(world, client_for, mod):
    # student_other is only enrolled in MATH; instructor_math only teaches MATH
    for user in (world.student_other, world.instructor_math):
        c = client_for(user)
        assert c.get(f"{B}/offerings/{world.offering_cs.pk}/modules/").status_code == 404
        assert c.get(f"{B}/offerings/{world.offering_cs.pk}/announcements/").status_code == 404
        assert c.get(f"{B}/offerings/{world.offering_cs.pk}/forum/").status_code == 404
        assert c.get(f"{B}/modules/{mod.pk}/items/").status_code == 404
    im = client_for(world.instructor_math)
    assert im.post(f"{B}/offerings/{world.offering_cs.pk}/modules/", {"title": "x"}).status_code == 404
    assert im.patch(f"{B}/modules/{mod.pk}/", {"title": "x"}).status_code == 404
    assert im.delete(f"{B}/modules/{mod.pk}/").status_code == 404
    assert im.post(f"{B}/modules/{mod.pk}/items/", {"type": "LINK", "title": "x", "url": "https://a.org"}).status_code == 404


def test_module_write_requires_content_manage(world, client_for, mod):
    url = f"{B}/offerings/{world.offering_cs.pk}/modules/"
    assert client_for(world.student).post(url, {"title": "x"}).status_code == 403
    assert client_for(world.hod_cs).post(url, {"title": "x"}).status_code == 403  # HOD views only
    assert client_for(world.student).patch(f"{B}/modules/{mod.pk}/", {"title": "x"}).status_code == 403


def test_module_crud_audited_and_delete_conflict(world, client_for):
    c = client_for(world.instructor_cs)
    res = c.post(f"{B}/offerings/{world.offering_cs.pk}/modules/", {"title": "M", "order_index": 2})
    assert res.status_code == 201
    mid = res.json()["id"]
    assert c.patch(f"{B}/modules/{mid}/", {"published": True}).json()["published"] is True
    c.post(f"{B}/modules/{mid}/items/", {"type": "PAGE", "title": "p", "body_html_sanitised": "<p>a</p>"})
    assert c.delete(f"{B}/modules/{mid}/").status_code == 409
    item = ContentItem.objects.get(module_id=mid)
    assert c.delete(f"{B}/items/{item.pk}/").status_code == 204
    assert c.delete(f"{B}/modules/{mid}/").status_code == 204
    assert AuditLog.objects.filter(action="module.create").exists()
    assert AuditLog.objects.filter(action="module.delete").exists()


# ---------------------------------------------------------------- content items
def test_page_xss_is_stripped_on_write(world, client_for, mod):
    c = client_for(world.instructor_cs)
    res = c.post(f"{B}/modules/{mod.pk}/items/", {"type": "PAGE", "title": "p", "body_html_sanitised": XSS})
    assert res.status_code == 201
    assert_clean(res.json()["body_html_sanitised"])
    assert_clean(ContentItem.objects.get(pk=res.json()["id"]).body_html_sanitised)
    assert "hi" in res.json()["body_html_sanitised"]
    res = c.patch(f"{B}/items/{res.json()['id']}/", {"body_html_sanitised": XSS})
    assert_clean(res.json()["body_html_sanitised"])


@pytest.mark.parametrize("url", [
    "https://evil.example/watch?v=abcdefghijk",
    "http://www.youtube.com/watch?v=abcdefghijk",  # not https
    "https://www.youtube.com.evil.example/x",
    "https://evil.example\\@www.youtube.com/x",
    "https://www.youtube.com@evil.example/x",
    "javascript:alert(1)",
    "https://www.youtube.com:8443/watch?v=abcdefghijk",
    "https://vimeo.com/123456",  # not on the allow-list
    "",
])
def test_video_disallowed_host_rejected(world, client_for, mod, url):
    res = client_for(world.instructor_cs).post(f"{B}/modules/{mod.pk}/items/",
                                               {"type": "VIDEO", "title": "v", "url": url})
    assert res.status_code == 400
    assert "url" in res.json()["error"]["fields"]


@pytest.mark.parametrize("url", ["https://www.youtube-nocookie.com/embed/abcdefghijk",
                                 "https://youtu.be/abcdefghijk", "https://player.vimeo.com/video/12345678"])
def test_video_allowed_host_accepted(world, client_for, mod, url):
    res = client_for(world.instructor_cs).post(f"{B}/modules/{mod.pk}/items/",
                                               {"type": "VIDEO", "title": "v", "url": url, "body_html_sanitised": "<p>x</p>"})
    assert res.status_code == 201
    assert res.json()["body_html_sanitised"] == ""


@pytest.mark.parametrize("url", ["javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,<script>1</script>",
                                 "file:///etc/passwd", "ftp://example.org/x", "//example.org/x", "https://",
                                 "https://user:pw@example.org/", "https://exa mple.org/", " javascript:alert(1)"])
def test_link_bad_scheme_rejected(world, client_for, mod, url):
    res = client_for(world.instructor_cs).post(f"{B}/modules/{mod.pk}/items/",
                                               {"type": "LINK", "title": "l", "url": url})
    assert res.status_code == 400


def test_link_http_and_https_accepted_and_required(world, client_for, mod):
    c = client_for(world.instructor_cs)
    for url in ("http://example.org/a", "https://example.org/a?b=1"):
        assert c.post(f"{B}/modules/{mod.pk}/items/", {"type": "LINK", "title": "l", "url": url}).status_code == 201
    assert c.post(f"{B}/modules/{mod.pk}/items/", {"type": "LINK", "title": "l"}).status_code == 400
    assert c.post(f"{B}/modules/{mod.pk}/items/", {"type": "BOGUS", "title": "l"}).status_code == 400


def test_item_type_cannot_change_and_patch_revalidates_url(world, client_for, mod):
    c = client_for(world.instructor_cs)
    item = ContentItem.objects.create(module=mod, type="LINK", title="l", url="https://example.org/")
    assert c.patch(f"{B}/items/{item.pk}/", {"type": "PAGE"}).status_code == 400
    assert c.patch(f"{B}/items/{item.pk}/", {"url": "javascript:alert(1)"}).status_code == 400
    assert c.patch(f"{B}/items/{item.pk}/", {"url": "https://example.org/new"}).status_code == 200


def test_students_cannot_write_items(world, client_for, mod):
    res = client_for(world.student).post(f"{B}/modules/{mod.pk}/items/",
                                         {"type": "LINK", "title": "l", "url": "https://example.org/"})
    assert res.status_code == 403


# ---------------------------------------------------------------- course announcements
def test_course_announcements(world, client_for):
    url = f"{B}/offerings/{world.offering_cs.pk}/announcements/"
    assert client_for(world.student).post(url, {"body_sanitised": "x"}).status_code == 403
    assert client_for(world.instructor_cs).post(
        url, {"body_sanitised": "x", "author": str(world.student.pk)}).status_code == 400  # D31
    res = client_for(world.instructor_cs).post(url, {"body_sanitised": XSS})
    assert res.status_code == 201
    assert_clean(res.json()["body_sanitised"])
    assert Announcement.objects.get(pk=res.json()["id"]).author == world.instructor_cs  # R-OWNER
    assert len(client_for(world.student).get(url).json()["results"]) == 1
    assert len(client_for(world.hod_cs).get(url).json()["results"]) == 1
    assert client_for(world.student_other).get(url).status_code == 404
    aid = res.json()["id"]
    assert client_for(world.student).delete(f"{B}/announcements/{aid}/").status_code == 403
    assert client_for(world.instructor_math).delete(f"{B}/announcements/{aid}/").status_code == 404
    assert client_for(world.instructor_cs).delete(f"{B}/announcements/{aid}/").status_code == 204


def test_empty_after_sanitising_is_rejected(world, client_for):
    url = f"{B}/offerings/{world.offering_cs.pk}/announcements/"
    assert client_for(world.instructor_cs).post(url, {"body_sanitised": "<script>alert(1)</script>"}).status_code == 400


# ---------------------------------------------------------------- forum
def test_forum_post_xss_sanitised_and_author_from_session(world, client_for):
    url = f"{B}/offerings/{world.offering_cs.pk}/forum/"
    assert client_for(world.student).post(
        url, {"body_sanitised": "x", "author_id": str(world.instructor_cs.pk)}).status_code == 400  # D31
    res = client_for(world.student).post(url, {"body_sanitised": XSS})
    assert res.status_code == 201
    assert_clean(res.json()["body_sanitised"])
    post = ForumPost.objects.get(pk=res.json()["id"])
    assert post.author == world.student
    assert_clean(post.body_sanitised)
    listing = client_for(world.instructor_cs).get(url).json()["results"]
    assert listing[0]["author_id"] == str(world.student.pk)


def test_forum_limits_and_closed_offering(world, client_for):
    url = f"{B}/offerings/{world.offering_cs.pk}/forum/"
    c = client_for(world.student)
    assert c.post(url, {"body_sanitised": "a" * 10_001}).status_code == 400
    assert c.post(url, {"body_sanitised": "ok"}).status_code == 201
    world.offering_cs.status = "CLOSED"
    world.offering_cs.save()
    assert c.post(url, {"body_sanitised": "late"}).status_code == 409
    assert client_for(world.instructor_cs).post(url, {"body_sanitised": "staff"}).status_code == 201


def test_withdrawn_student_cannot_use_forum(world, client_for):
    Enrolment.objects.filter(user=world.student, offering=world.offering_cs).update(status="WITHDRAWN")
    url = f"{B}/offerings/{world.offering_cs.pk}/forum/"
    assert client_for(world.student).get(url).status_code == 404
    assert client_for(world.student).post(url, {"body_sanitised": "x"}).status_code == 404


def test_forum_delete_rules(world, client_for):
    post = ForumPost.objects.create(offering=world.offering_cs, author=world.student, body_sanitised="mine")
    other = ForumPost.objects.create(offering=world.offering_cs, author=world.instructor_cs, body_sanitised="theirs")
    c = client_for(world.student)
    assert c.delete(f"{B}/forum/{other.pk}/").status_code == 403  # not author, not moderator
    assert client_for(world.student_other).delete(f"{B}/forum/{post.pk}/").status_code == 404
    ForumPost.objects.filter(pk=post.pk).update(created_at=timezone.now() - datetime.timedelta(minutes=16))
    assert c.delete(f"{B}/forum/{post.pk}/").status_code == 403  # author window expired
    assert client_for(world.instructor_math).delete(f"{B}/forum/{post.pk}/").status_code == 404
    assert client_for(world.instructor_cs).delete(f"{B}/forum/{post.pk}/").status_code == 204  # moderator
    fresh = ForumPost.objects.create(offering=world.offering_cs, author=world.student, body_sanitised="new")
    assert c.delete(f"{B}/forum/{fresh.pk}/").status_code == 204
    assert AuditLog.objects.filter(action="forum.moderate_delete").exists()


# ---------------------------------------------------------------- messages
def test_message_send_and_boxes(world, client_for):
    sender, other = client_for(world.student), client_for(world.instructor_cs)
    assert sender.post(f"{B}/messages/", {"recipient_id": str(world.instructor_cs.pk), "body": "x",
                                          "author_id": str(world.hod_cs.pk)}).status_code == 400  # D31
    res = sender.post(f"{B}/messages/", {"recipient_id": str(world.instructor_cs.pk), "body": XSS})
    assert res.status_code == 201
    assert_clean(res.json()["body_sanitised"])
    assert Message.objects.get(pk=res.json()["id"]).author == world.student
    assert len(other.get(f"{B}/messages/?box=inbox").json()["results"]) == 1
    assert other.get(f"{B}/messages/?box=sent").json()["results"] == []
    assert len(sender.get(f"{B}/messages/?box=sent").json()["results"]) == 1
    assert sender.get(f"{B}/messages/").json()["results"] == []  # default inbox
    assert sender.get(f"{B}/messages/?box=all").status_code == 400


def test_cannot_read_others_messages(world, client_for):
    Message.objects.create(author=world.student, recipient=world.instructor_cs, body_sanitised="secret")
    for user in (world.student_other, world.hod_cs, world.registrar, world.instructor_math):
        c = client_for(user)
        for box in ("inbox", "sent"):
            assert c.get(f"{B}/messages/?box={box}").json()["results"] == []


def test_message_recipient_rule(world, client_for):
    c = client_for(world.student_other)  # MATH only
    # shares MATH with instructor_math, nothing with instructor_cs
    assert c.post(f"{B}/messages/", {"recipient_id": str(world.instructor_math.pk), "body": "hi"}).status_code == 201
    assert c.post(f"{B}/messages/", {"recipient_id": str(world.instructor_cs.pk), "body": "hi"}).status_code == 403
    assert c.post(f"{B}/messages/", {"recipient_id": "00000000-0000-4000-8000-000000000000", "body": "hi"}).status_code == 403
    assert c.post(f"{B}/messages/", {"recipient_id": str(world.student_other.pk), "body": "hi"}).status_code == 400
    # HOD/REGISTRAR may message anyone active
    assert client_for(world.registrar).post(
        f"{B}/messages/", {"recipient_id": str(world.student_other.pk), "body": "notice"}).status_code == 201


def test_message_withdrawn_enrolment_breaks_shared_offering(world, client_for):
    Enrolment.objects.filter(user=world.student_other, offering=world.offering_math).update(status="WITHDRAWN")
    res = client_for(world.student_other).post(
        f"{B}/messages/", {"recipient_id": str(world.instructor_math.pk), "body": "hi"})
    assert res.status_code == 403


def test_message_limits_and_auditor_forbidden(world, client_for):
    c = client_for(world.student)
    assert c.post(f"{B}/messages/", {"recipient_id": str(world.instructor_cs.pk), "body": "a" * 5001}).status_code == 400
    assert c.post(f"{B}/messages/", {"recipient_id": str(world.instructor_cs.pk)}).status_code == 400
    assert client_for(world.auditor).post(
        f"{B}/messages/", {"recipient_id": str(world.student.pk), "body": "x"}).status_code == 403


def test_message_contacts_only_shared_offerings(world, client_for):
    ids = {r["id"] for r in client_for(world.student_other).get(f"{B}/messages/contacts/").json()["results"]}
    assert str(world.instructor_math.pk) in ids and str(world.student.pk) in ids
    assert str(world.instructor_cs.pk) not in ids and str(world.student_other.pk) not in ids


# ---------------------------------------------------------------- attendance
def _att_url(world):
    return f"{B}/offerings/{world.offering_cs.pk}/attendance/"


def _today():
    return timezone.now().date().isoformat()


def test_attendance_instructor_records_and_upserts(world, client_for):
    c = client_for(world.instructor_cs)
    body = {"session_date": _today(), "records": [{"user_id": str(world.student.pk), "status": "PRESENT"}]}
    assert c.post(_att_url(world), body).status_code == 200
    body["records"][0]["status"] = "LATE"
    res = c.post(_att_url(world), body)
    assert res.status_code == 200 and res.json()["results"][0]["status"] == "LATE"
    listing = c.get(_att_url(world) + f"?session_date={_today()}").json()
    assert listing["count"] == 1
    assert AuditLog.objects.filter(action="attendance.record").exists()


def test_attendance_validation(world, client_for):
    c = client_for(world.instructor_cs)
    sid = str(world.student.pk)
    tomorrow = (timezone.now().date() + datetime.timedelta(days=1)).isoformat()
    ok = [{"user_id": sid, "status": "PRESENT"}]
    assert c.post(_att_url(world), {"session_date": tomorrow, "records": ok}).status_code == 400
    assert c.post(_att_url(world), {"session_date": _today(), "records": [{"user_id": sid, "status": "SKIVING"}]}).status_code == 400
    assert c.post(_att_url(world), {"session_date": _today(), "records": ok + ok}).status_code == 400
    assert c.post(_att_url(world), {"session_date": _today(), "records": []}).status_code == 400
    # not enrolled in this offering / an instructor, not a student
    for uid in (world.student_other.pk, world.instructor_cs.pk):
        res = c.post(_att_url(world), {"session_date": _today(), "records": [{"user_id": str(uid), "status": "PRESENT"}]})
        assert res.status_code == 400
    assert c.get(_att_url(world) + "?session_date=nope").status_code == 400


def test_attendance_access_control(world, client_for):
    body = {"session_date": _today(), "records": [{"user_id": str(world.student.pk), "status": "PRESENT"}]}
    assert client_for(world.student).post(_att_url(world), body).status_code == 403
    assert client_for(world.hod_cs).post(_att_url(world), body).status_code == 403
    assert client_for(world.registrar).post(_att_url(world), body).status_code == 403
    assert client_for(world.instructor_math).post(_att_url(world), body).status_code == 404
    assert client_for(world.instructor_math).get(_att_url(world)).status_code == 404
    assert client_for(world.student_other).get(_att_url(world)).status_code == 404


def test_attendance_students_see_only_own_rows(world, client_for):
    Enrolment.objects.get_or_create(user=world.student_other, offering=world.offering_cs)
    client_for(world.instructor_cs).post(_att_url(world), {"session_date": _today(), "records": [
        {"user_id": str(world.student.pk), "status": "PRESENT"},
        {"user_id": str(world.student_other.pk), "status": "ABSENT"}]})
    mine = client_for(world.student).get(_att_url(world)).json()
    assert [r["user_id"] for r in mine["results"]] == [str(world.student.pk)]
    assert client_for(world.instructor_cs).get(_att_url(world)).json()["count"] == 2
    assert client_for(world.hod_cs).get(_att_url(world)).json()["count"] == 2


# ---------------------------------------------------------------- csrf
def test_writes_enforce_csrf(world, client_for):
    c = client_for(world.instructor_cs, enforce_csrf=True)
    res = c.post(f"{B}/offerings/{world.offering_cs.pk}/modules/", {"title": "x"})
    assert res.status_code == 403
    assert not Module.objects.filter(title="x").exists()


def test_non_object_json_body_rejected(world, client_for):
    c = client_for(world.instructor_cs)
    res = c.post(f"{B}/offerings/{world.offering_cs.pk}/modules/", ["x"], format="json")
    assert res.status_code == 400

