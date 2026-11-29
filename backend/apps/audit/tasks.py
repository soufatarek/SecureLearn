from celery import shared_task

from apps.audit.services import chain_anchor


@shared_task(name="audit.anchor_audit_chain")
def anchor_audit_chain() -> dict:
    # chain_anchor() itself emits the signed 'audit.anchor' security event.
    return chain_anchor()
