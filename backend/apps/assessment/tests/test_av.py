"""clamd INSTREAM client (WP2): protocol framing, verdict parsing and fail-closed behaviour."""

import socket
import struct
import threading

import pytest

from apps.assessment.services.av import ClamdScanner, ScannerUnavailable, get_scanner, parse_reply


@pytest.mark.parametrize("reply, verdict, signature", [
    (b"stream: OK\0", "CLEAN", ""),
    (b"stream: Eicar-Test-Signature FOUND\0", "INFECTED", "Eicar-Test-Signature"),
    (b"stream: Win.Test.EICAR_HDB-1 FOUND\0", "INFECTED", "Win.Test.EICAR_HDB-1"),
    (b"stream: Bad;Name$<script> FOUND\0", "INFECTED", "BadNamescript"),
])
def test_parse_reply(reply, verdict, signature):
    result = parse_reply(reply)
    assert (result.verdict, result.signature) == (verdict, signature)


@pytest.mark.parametrize("reply", [b"INSTREAM size limit exceeded. ERROR\0", b"stream: lstat() failed ERROR\0",
                                   b"", b"garbage\0", b"stream: OKAY\0"])
def test_parse_reply_without_verdict_is_unavailable(reply):
    with pytest.raises(ScannerUnavailable):
        parse_reply(reply)


def test_signature_is_capped():
    assert len(parse_reply(b"stream: " + b"A" * 500 + b" FOUND\0").signature) == 200


class FakeClamd:
    """One-shot TCP server speaking just enough of the INSTREAM protocol."""

    def __init__(self, reply: bytes):
        self.reply = reply
        self.received = b""
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.sock.accept()
        with conn:
            buf = b""
            while not buf.endswith(struct.pack("!I", 0)) or b"zINSTREAM\0" not in buf:
                data = conn.recv(65536)
                if not data:
                    break
                buf += data
            self.received = buf
            conn.sendall(self.reply)
        self.sock.close()


def test_scanner_speaks_instream(tmp_path, settings):
    path = tmp_path / "f"
    path.write_bytes(b"hello" * 100_000)  # several chunks
    server = FakeClamd(b"stream: OK\0")
    settings.CLAMAV_HOST, settings.CLAMAV_PORT = "127.0.0.1", server.port
    assert ClamdScanner().scan_path(path).verdict == "CLEAN"
    server.thread.join(5)
    assert server.received.startswith(b"zINSTREAM\0")
    assert server.received.endswith(struct.pack("!I", 0))
    assert struct.unpack("!I", server.received[10:14])[0] == 65536


def test_scanner_reports_infection(tmp_path, settings):
    path = tmp_path / "f"
    path.write_bytes(b"x")
    server = FakeClamd(b"stream: Eicar-Test-Signature FOUND\0")
    settings.CLAMAV_HOST, settings.CLAMAV_PORT = "127.0.0.1", server.port
    result = ClamdScanner().scan_path(path)
    assert (result.verdict, result.signature) == ("INFECTED", "Eicar-Test-Signature")


def test_scanner_fails_closed(tmp_path, settings):
    path = tmp_path / "f"
    path.write_bytes(b"x")
    settings.CLAMAV_HOST = ""
    with pytest.raises(ScannerUnavailable):
        ClamdScanner().scan_path(path)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
    probe.close()  # nothing listens here now
    settings.CLAMAV_HOST, settings.CLAMAV_PORT = "127.0.0.1", free_port
    with pytest.raises(ScannerUnavailable):
        ClamdScanner().scan_path(path)
    with pytest.raises(ScannerUnavailable):
        ClamdScanner().scan_path(tmp_path / "missing")


def test_get_scanner_uses_the_setting(settings):
    settings.AV_SCANNER = "apps.assessment.services.av.ClamdScanner"
    assert isinstance(get_scanner(), ClamdScanner)
