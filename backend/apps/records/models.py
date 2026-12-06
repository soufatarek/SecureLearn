"""records: ``issued_transcripts`` (D36). Everything else in this app reads other apps' models (docs/SPEC.md).

FROZEN by the foundation; the model was approved in design review in SRS_CONFORMANCE_SPEC WP4.
"""

from django.conf import settings
from django.db import models

from apps.core.models import UUIDModel
from apps.core.scoping import ScopePaths


class IssuedTranscript(UUIDModel):
    """One signed transcript. ``payload`` is exactly the signed bytes (canonical JSON text); ``sha256`` is its
    hash (what the PDF's QR code carries) and ``signature`` the Ed25519 signature, base64url without padding.
    Issued rows are never edited: revocation (``revoked_at``) is the only change, e.g. on erasure."""

    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="issued_transcripts")
    payload = models.TextField()
    sha256 = models.CharField(max_length=64)
    signature = models.TextField()
    kid = models.CharField(max_length=64)
    issued_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    rbac = ScopePaths(owner=("student_id",))

    class Meta:
        db_table = "issued_transcripts"
