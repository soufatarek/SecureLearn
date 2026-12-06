"""Domain errors. The global handler maps ``default_code`` to the error envelope code."""

from rest_framework import status
from rest_framework.exceptions import APIException, PermissionDenied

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


class PreconditionFailed(APIException):
    """If-Match did not match the current version (D35): someone else changed the grade."""

    status_code = status.HTTP_412_PRECONDITION_FAILED
    default_code = "precondition_failed"
    default_detail = "This grade was changed by someone else. Reload it and try again."


class PreconditionRequired(APIException):
    status_code = status.HTTP_428_PRECONDITION_REQUIRED
    default_code = "precondition_required"
    default_detail = "Send the grade version in an If-Match header."
