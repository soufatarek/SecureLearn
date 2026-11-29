"""Word 5-gram Jaccard similarity between submissions of one assignment (optional feature)."""

from __future__ import annotations

from decimal import Decimal

from apps.assessment.models import Submission
from apps.core.sanitiser import to_plain_text

SHINGLE = 5
MAX_SUBMISSIONS = 500  # O(n^2): bounded


def shingles(text: str) -> set[tuple[str, ...]]:
    words = to_plain_text(text).lower().split()
    if len(words) < SHINGLE:
        return {tuple(words)} if words else set()
    return {tuple(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def compute(assignment_id) -> int:
    """Store max similarity (x100) on each submission. Caller sets the RLS user (R-RLS)."""
    subs = list(Submission.objects.filter(assignment_id=assignment_id).order_by("id")[:MAX_SUBMISSIONS])
    sets = [shingles(s.answer_html_sanitised) for s in subs]
    for i, sub in enumerate(subs):
        best = max((jaccard(sets[i], sets[j]) for j in range(len(subs)) if j != i), default=0.0)
        Submission.objects.filter(pk=sub.pk).update(similarity_score=Decimal(str(round(best * 100, 2))))
    return len(subs)
