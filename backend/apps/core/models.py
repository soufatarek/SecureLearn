"""Abstract base models. Every table has created_at/updated_at; ids are random UUIDs."""

import uuid

from django.db import models


class TimeStampedModel(models.Model):
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class UUIDModel(TimeStampedModel):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    class Meta:
        abstract = True


class InsertOnlyModelMixin:
    """Refuses UPDATE/DELETE through the ORM. Postgres triggers enforce the same rule in the DB."""

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise PermissionError(f"{type(self).__name__} rows are insert-only")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError(f"{type(self).__name__} rows are insert-only")


def enum_check(field: str, choices, name: str) -> models.CheckConstraint:
    """DB-level CHECK that ``field`` holds one of the TextChoices values."""
    return models.CheckConstraint(condition=models.Q(**{f"{field}__in": [c.value for c in choices]}), name=name)
