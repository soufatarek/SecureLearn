"""Assessment test fixtures: uploads go to a temp directory and the antivirus is a fake (never clamd)."""

import pytest

from apps.assessment.services.av import ScannerUnavailable, ScanResult

# The EICAR marker WITHOUT the full 68-byte signature, so Windows Defender does not quarantine the test file
# on the developer host. FakeScanner treats it as the EICAR test file.
EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


class FakeScanner:
    """Marker in the file means INFECTED; ``FakeScanner.outage = True`` means clamd is down."""

    outage = False
    calls = 0

    def scan_path(self, path):
        type(self).calls += 1
        if type(self).outage:
            raise ScannerUnavailable("fake outage")
        with open(path, "rb") as fh:
            data = fh.read()
        if EICAR_MARKER in data:
            return ScanResult("INFECTED", "Win.Test.EICAR_HDB-1")
        return ScanResult("CLEAN", "")


@pytest.fixture(autouse=True)
def upload_env(settings, tmp_path):
    settings.SUBMISSION_UPLOAD_ROOT = tmp_path / "uploads"
    settings.AV_SCANNER = "apps.assessment.tests.conftest.FakeScanner"
    FakeScanner.outage = False
    FakeScanner.calls = 0
    yield tmp_path / "uploads"
    FakeScanner.outage = False
