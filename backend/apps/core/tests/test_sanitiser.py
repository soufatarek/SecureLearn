import pytest

from apps.core.sanitiser import PROFILE_RICH, sanitise_html, to_plain_text
from apps.delivery.models import ForumPost


@pytest.mark.parametrize("payload", [
    "<script>alert(1)</script>",
    '<img src=x onerror="alert(1)">',
    '<a href="javascript:alert(1)">x</a>',
    '<iframe src="https://evil.example"></iframe>',
    '<p style="background:url(javascript:alert(1))" onclick="x()">t</p>',
    "<svg><script>alert(1)</script></svg>",
])
def test_xss_vectors_neutralised(payload):
    out = sanitise_html(payload, PROFILE_RICH).lower()
    for bad in ("<script", "onerror", "javascript:", "<iframe", "onclick", "style=", "<svg", "<img"):
        assert bad not in out


def test_links_get_safe_rel():
    out = sanitise_html('<a href="https://example.org">ok</a>')
    assert 'rel="noopener noreferrer nofollow"' in out


def test_idempotent():
    once = sanitise_html("<p>Hello <b>world</b><script>x</script></p>")
    assert sanitise_html(once) == once


def test_plain_text():
    assert to_plain_text("<b>Hi</b><script>x</script>") == "Hi"


@pytest.mark.django_db
def test_model_field_sanitises_on_save(world):
    post = ForumPost.objects.create(offering=world.offering_cs, author=world.student,
                                    body_sanitised='<p onclick="steal()">hi</p><script>bad()</script>')
    assert post.body_sanitised == "<p>hi</p>"
    assert ForumPost.objects.get(pk=post.pk).body_sanitised == "<p>hi</p>"
    ForumPost.objects.filter(pk=post.pk).update(body_sanitised="<script>x</script>ok")  # update() path too
    assert ForumPost.objects.get(pk=post.pk).body_sanitised == "ok"
