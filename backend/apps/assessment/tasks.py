from celery import shared_task

from apps.core.db import rls_user

from .services import similarity


@shared_task(name="assessment.compute_similarity")
def compute_similarity(assignment_id: str, user_id: str) -> int:
    """Runs as the instructor who triggered it so RLS shows only submissions they may see."""
    with rls_user(user_id):
        return similarity.compute(assignment_id)
