"""Domain errors. The global handler maps ``default_code`` to the error envelope code."""

from rest_framework.exceptions import PermissionDenied

from apps.core.exceptions import Conflict


class PublishedImmutable(Conflict):
    default_code = "published_immutable"
    default_detail = "Published grades can only be changed through an approved grade change request."


class SodViolation(PermissionDenied):
    default_code = "sod_violation"
    default_detail = "Separation of duties: you cannot act on your own work."


class FileNotAvailable(Conflict):
    default_code = "file_not_available"
    default_detail = "This file is not available for download."
