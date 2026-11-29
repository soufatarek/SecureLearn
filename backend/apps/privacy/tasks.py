from celery import shared_task

from apps.privacy.services import apply_retention


@shared_task(name="privacy.retention_anonymise")
def retention_anonymise() -> dict:
    # Daily via Celery beat (SPEC 8.7); each anonymisation is audited by apply_retention().
    return {"anonymised": apply_retention()}
