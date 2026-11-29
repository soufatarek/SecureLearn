import datetime

import pytest
from django.db import connection
from django.test import override_settings

from apps.accounts.models import User, UserProfile
from apps.core import crypto
from apps.core.fields import SanitisedHTMLField  # noqa: F401  (import check)

pytestmark = pytest.mark.django_db


def raw_column(table, column, pk_col, pk):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {column} FROM {table} WHERE {pk_col} = %s", [str(pk) if connection.vendor ==
                       "postgresql" else pk.hex])
        return bytes(cursor.fetchone()[0])


@pytest.fixture
def profile():
    user = User.objects.create_user(email="Enc@Example.org", full_name="Enc Test")
    return UserProfile.objects.create(user=user, national_id="29001011234567", phone="+20 100 000 0000",
                                      date_of_birth=datetime.date(1990, 1, 1), address="1 Nile St, Cairo")


def test_roundtrip(profile):
    fresh = UserProfile.objects.get(pk=profile.pk)
    assert fresh.national_id == "29001011234567"
    assert fresh.date_of_birth == datetime.date(1990, 1, 1)
    assert fresh.address == "1 Nile St, Cairo"


def test_database_holds_only_ciphertext(profile):
    raw = raw_column("user_profiles", "national_id_enc", "user_id", profile.pk)
    assert b"29001011234567" not in raw
    assert raw[0] == crypto.VERSION
    assert crypto.key_id_of(raw) == "test1"


def test_nonce_is_random(profile):
    a = crypto.encrypt("same", b"aad")
    b = crypto.encrypt("same", b"aad")
    assert a != b


def test_ciphertext_bound_to_row_and_column(profile):
    other_user = User.objects.create_user(email="other@example.org", full_name="Other")
    other = UserProfile.objects.create(user=other_user, national_id="1")
    stolen = raw_column("user_profiles", "national_id_enc", "user_id", profile.pk)
    UserProfile.objects.filter(pk=other.pk).update(national_id=stolen)  # attacker swaps ciphertext
    with pytest.raises(crypto.DecryptionError):
        _ = UserProfile.objects.get(pk=other.pk).national_id
    with pytest.raises(crypto.DecryptionError):  # same row, different column
        crypto.decrypt(stolen, f"user_profiles.phone_enc|{profile.pk}".encode())


def test_tampered_ciphertext_rejected(profile):
    raw = bytearray(raw_column("user_profiles", "phone_enc", "user_id", profile.pk))
    raw[-1] ^= 0x01
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(bytes(raw), f"user_profiles.phone_enc|{profile.pk}".encode())


def test_plaintext_cannot_bypass_encryption(profile):
    with pytest.raises(TypeError):
        UserProfile.objects.filter(pk=profile.pk).update(phone="+20 plaintext")


def test_key_rotation_old_key_still_decrypts(profile):
    with override_settings(FIELD_ENCRYPTION_ACTIVE_KEY="test0"):
        p = UserProfile.objects.get(pk=profile.pk)
        p.phone = "+20 111"
        p.save()
        assert crypto.key_id_of(raw_column("user_profiles", "phone_enc", "user_id", profile.pk)) == "test0"
    fresh = UserProfile.objects.get(pk=profile.pk)
    assert fresh.phone == "+20 111"  # active key is test1 again; test0 still readable


def test_null_stays_null():
    user = User.objects.create_user(email="n@example.org", full_name="N")
    p = UserProfile.objects.create(user=user)
    assert UserProfile.objects.get(pk=p.pk).national_id is None
