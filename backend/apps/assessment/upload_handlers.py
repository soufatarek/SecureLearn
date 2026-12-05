"""Upload handler for the coursework route (WP2): streams to a temp file and stops at the size cap."""

from django.conf import settings
from django.core.files.uploadhandler import StopUpload, TemporaryFileUploadHandler


class LimitedTemporaryFileUploadHandler(TemporaryFileUploadHandler):
    """Always writes to a temp file (on the /tmp tmpfs), never into memory, and aborts the upload with a
    connection reset as soon as more than SUBMISSION_UPLOAD_MAX_BYTES of file data have arrived.
    ``request.upload_too_large`` tells the view why the file part is missing."""

    def __init__(self, request=None):
        super().__init__(request)
        self._received = 0

    def receive_data_chunk(self, raw_data, start):
        self._received += len(raw_data)
        if self._received > settings.SUBMISSION_UPLOAD_MAX_BYTES:
            if self.request is not None:
                self.request.upload_too_large = True
            raise StopUpload(connection_reset=True)
        return super().receive_data_chunk(raw_data, start)
