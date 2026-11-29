"""audit_logs: insert-only, SHA-256 hash-chained. FROZEN.

Insert-only is enforced three times: InsertOnlyModelMixin (ORM), a Postgres trigger
(core migration 0001) and DB privileges (lms_app has no UPDATE/DELETE/TRUNCATE).
Write entries only through apps.audit.services.record().
"""

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.models import InsertOnlyModelMixin, TimeStampedModel, enum_check


class Outcome(models.TextChoices):
    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    ERROR = "ERROR"


class AuditLog(InsertOnlyModelMixin, TimeStampedModel):
    id = models.BigAutoField(primary_key=True)  # BIGSERIAL
    ts = models.DateTimeField(default=timezone.now, db_index=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                              related_name="+")
    actor_role = models.CharField(max_length=128, blank=True, default="")
    action = models.CharField(max_length=100)  # dotted verb, e.g. auth.login, grade.publish
    object_type = models.CharField(max_length=64, blank=True, default="")
    object_id = models.CharField(max_length=64, blank=True, default="")
    ip = models.GenericIPAddressField(null=True, blank=True)
    outcome = models.CharField(max_length=8, choices=Outcome.choices)
    prev_hash = models.CharField(max_length=64)
    hash = models.CharField(max_length=64, unique=True)

    class Meta:
        db_table = "audit_logs"
        constraints = [enum_check("outcome", Outcome, "audit_logs_outcome_valid")]
        indexes = [
            models.Index(fields=["actor", "ts"], name="audit_logs_actor_ts_idx"),
            models.Index(fields=["action", "ts"], name="audit_logs_action_ts_idx"),
        ]
