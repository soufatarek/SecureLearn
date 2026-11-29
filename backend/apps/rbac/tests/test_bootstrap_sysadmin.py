import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from apps.accounts.models import User
from apps.rbac.models import UserRole

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def bootstrap_password(monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "bootstrap-passphrase-for-tests-1")


@pytest.mark.parametrize("email", ["not-an-email", "admin@", "@example.org", "a b@example.org"])
def test_invalid_email_is_refused_before_anything_is_saved(email):
    with pytest.raises(CommandError, match="valid email"):
        call_command("bootstrap_sysadmin", "--email", email)
    assert not User.objects.exists()
    assert not UserRole.objects.filter(role__code="SYSADMIN").exists()


def test_valid_email_is_normalised_and_granted_sysadmin():
    call_command("bootstrap_sysadmin", "--email", " Admin@Example.ORG ")
    user = User.objects.get(email="admin@example.org")
    assert UserRole.objects.filter(user=user, role__code="SYSADMIN").exists()
