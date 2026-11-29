"""Extension E2: data_subject_requests (GDPR / Law 151/2020 rights). FROZEN.
Consents live in apps.accounts (consents table) per the milestone-1 schema."""

from django.conf import settings
from django.db import models

from apps.core.models import UUIDModel, enum_check
from apps.core.scoping import ScopePaths


class DsrType(models.TextChoices):
    ACCESS = "ACCESS"  # export of own data (JSON)
    RECTIFICATION = "RECTIFICATION"
    ERASURE = "ERASURE"  # anonymise; academic records kept for the 6-year retention period
    RESTRICTION = "RESTRICTION"


class DsrStatus(models.TextChoices):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"


class DataSubjectRequest(UUIDModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="dsr_requests")
    type = models.CharField(max_length=16, choices=DsrType.choices)
    status = models.CharField(max_length=16, choices=DsrStatus.choices, default=DsrStatus.OPEN)
    details = models.TextField(blank=True, default="")  # plain text from the requester
    handled_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                   related_name="+", db_column="handled_by")
    completed_at = models.DateTimeField(null=True, blank=True)
    # Handler's note on the latest decision (plain text, shown to the subject and DSR staff).
    handler_note = models.TextField(blank=True, default="")

    rbac = ScopePaths(owner=("user_id",))

    class Meta:
        db_table = "data_subject_requests"
        ordering = ["-created_at"]
        constraints = [
            enum_check("type", DsrType, "dsr_type_valid"),
            enum_check("status", DsrStatus, "dsr_status_valid"),
            models.CheckConstraint(condition=~models.Q(handled_by=models.F("user")), name="dsr_handler_not_subject"),
        ]
