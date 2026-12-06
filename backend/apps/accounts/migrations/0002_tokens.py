"""WP3: rotating refresh tokens, device binding and revoke reasons (D32, D33).

``sessions`` becomes the token family: refresh_token_hash is renamed session_key_hash (it always held
the hash of the Django session key). Every open session is revoked as SUPERSEDED so everyone signs
in again once and no pre-WP3 session lacks a device binding.
"""

import uuid

import django.db.models.deletion
from django.db import migrations, models
from django.utils import timezone


def supersede_open_sessions(apps, schema_editor):
    UserSession = apps.get_model("accounts", "UserSession")
    UserSession.objects.filter(revoked_at__isnull=True).update(
        revoked_at=timezone.now(), revoke_reason="SUPERSEDED")


REASONS = ["LOGOUT", "USER", "PASSWORD", "MFA", "ADMIN", "REFRESH_REUSE", "REFRESH_BINDING", "DEVICE_DRIFT",
           "SUPERSEDED", "ERASURE", "RECOVERY"]


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0001_initial"),
    ]

    operations = [
        migrations.RenameField(model_name="usersession", old_name="refresh_token_hash", new_name="session_key_hash"),
        migrations.AddField(model_name="usersession", name="device_hash",
                            field=models.CharField(blank=True, default="", max_length=64)),
        migrations.AddField(model_name="usersession", name="ua_family",
                            field=models.CharField(blank=True, default="", max_length=64)),
        migrations.AddField(model_name="usersession", name="last_refreshed_at",
                            field=models.DateTimeField(blank=True, null=True)),
        migrations.AddField(model_name="usersession", name="revoke_reason",
                            field=models.CharField(blank=True, default="", max_length=32)),
        migrations.AddConstraint(
            model_name="usersession",
            constraint=models.CheckConstraint(
                condition=models.Q(("revoke_reason", ""), ("revoke_reason__in", REASONS), _connector="OR"),
                name="sessions_revoke_reason_valid"),
        ),
        migrations.CreateModel(
            name="RefreshToken",
            fields=[
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("token_hash", models.CharField(max_length=64, unique=True)),
                ("generation", models.PositiveIntegerField()),
                ("used_at", models.DateTimeField(blank=True, null=True)),
                ("access_jti", models.CharField(max_length=32)),
                ("access_expires_at", models.DateTimeField()),
                ("session", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                                              related_name="refresh_tokens", to="accounts.usersession")),
            ],
            options={"db_table": "refresh_tokens"},
        ),
        migrations.AddConstraint(
            model_name="refreshtoken",
            constraint=models.UniqueConstraint(fields=("session", "generation"),
                                               name="refresh_tokens_one_per_generation"),
        ),
        migrations.AddIndex(
            model_name="refreshtoken",
            index=models.Index(fields=["session", "used_at"], name="refresh_session_used_idx"),
        ),
        migrations.RunPython(supersede_open_sessions, migrations.RunPython.noop),
    ]
