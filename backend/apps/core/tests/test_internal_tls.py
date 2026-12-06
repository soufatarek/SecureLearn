"""WP7a (D42): gunicorn's internal mTLS configuration and a live handshake test.

The config tests run ``gunicorn.conf.py`` in a subprocess (it reads the environment at import time). The live test
needs gunicorn to listen on a socket, which needs ``fcntl``, so it is skipped on Windows and runs in the Postgres test
container (``docker compose --profile test run --rm test``).
"""

import datetime
import http.client
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BACKEND_DIR = Path(__file__).resolve().parents[3]
GUNICORN_CONF = BACKEND_DIR / "gunicorn.conf.py"

_LOAD = (
    "import runpy, ssl, sys\n"
    "ns = runpy.run_path('gunicorn.conf.py')\n"
    "print('loaded', ns.get('cert_reqs') == ssl.CERT_REQUIRED if 'cert_reqs' in ns else 'plain')\n"
    "if 'ssl_context' in ns:\n"
    "    ctx = ns['ssl_context'](None, lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))\n"
    "    print(ctx.minimum_version == ssl.TLSVersion.TLSv1_3)\n"
    "    print(ns['ssl_context'](None, lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)) is ctx)\n"  # cached per process
    "print(ns.get('control_socket_disable'))\n"
)


def _run_conf(**env) -> subprocess.CompletedProcess:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("GUNICORN_",))}
    base.update(env)
    return subprocess.run([sys.executable, "-c", _LOAD], cwd=BACKEND_DIR, env=base,
                          capture_output=True, text=True, timeout=30)


def test_gunicorn_conf_refuses_to_load_without_tls_settings():
    result = _run_conf()
    assert result.returncode != 0
    assert "RuntimeError" in result.stderr and "GUNICORN_TLS_CERT is required" in result.stderr


def test_gunicorn_conf_plaintext_needs_an_explicit_debug_flag():
    result = _run_conf(GUNICORN_ALLOW_PLAINTEXT="true")
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["loaded", "plain", "True"]
    # Anything but "true" keeps the refusal.
    assert _run_conf(GUNICORN_ALLOW_PLAINTEXT="yes").returncode != 0


def test_gunicorn_conf_requires_client_certificates_and_tls13(tmp_path):
    files = {name: tmp_path / name for name in ("cert.pem", "key.pem", "ca.pem")}
    for path in files.values():
        path.write_text("placeholder")  # existence is checked here; content only matters in the live test
    result = _run_conf(GUNICORN_TLS_CERT=str(files["cert.pem"]), GUNICORN_TLS_KEY=str(files["key.pem"]),
                       GUNICORN_TLS_CA=str(files["ca.pem"]))
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["loaded", "True", "True", "True", "True"]


def test_gunicorn_conf_refuses_a_missing_tls_file(tmp_path):
    present = tmp_path / "present.pem"
    present.write_text("x")
    result = _run_conf(GUNICORN_TLS_CERT=str(present), GUNICORN_TLS_KEY=str(present),
                       GUNICORN_TLS_CA=str(tmp_path / "missing.pem"))
    assert result.returncode != 0 and "gunicorn TLS file missing" in result.stderr


def test_gunicorn_worker_count_is_configurable():
    code = "import runpy; print(runpy.run_path('gunicorn.conf.py')['workers'])"
    base = {k: v for k, v in os.environ.items() if not k.startswith("GUNICORN_")}
    default = subprocess.run([sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True,
                             env={**base, "GUNICORN_ALLOW_PLAINTEXT": "true"}, timeout=30)
    assert default.stdout.strip() == "3"
    eight = subprocess.run([sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True,
                           env={**base, "GUNICORN_ALLOW_PLAINTEXT": "true", "GUNICORN_WORKERS": "8"}, timeout=30)
    assert eight.stdout.strip() == "8"


# --------------------------------------------------------------------------- live mTLS handshake
def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(ca_key, ca_cert, cn, eku, san=None, expired=False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        now = now - datetime.timedelta(days=30)  # valid from 30 days ago, expired 29 days ago
    builder = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                            data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage(eku), critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def _write(tmp_path: Path, stem: str, key, cert) -> tuple[str, str]:
    crt, pem = tmp_path / f"{stem}.crt", tmp_path / f"{stem}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    return str(crt), str(pem)


@pytest.fixture
def mtls_server(tmp_path):
    if sys.platform == "win32":
        pytest.skip("gunicorn needs fcntl; this test runs in the Postgres test container")
    import ipaddress

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_cert = (x509.CertificateBuilder().subject_name(_name("Test Internal CA")).issuer_name(_name("Test Internal CA"))
               .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .sign(ca_key, hashes.SHA384()))
    ca_file = tmp_path / "ca.crt"
    ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    server = _write(tmp_path, "server", *_issue(
        ca_key, ca_cert, "backend", [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
        [x509.DNSName("backend"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]))
    client = _write(tmp_path, "client", *_issue(ca_key, ca_cert, "nginx", [ExtendedKeyUsageOID.CLIENT_AUTH],
                                                [x509.DNSName("nginx")]))
    server_only = _write(tmp_path, "serveronly", *_issue(
        ca_key, ca_cert, "redis", [ExtendedKeyUsageOID.SERVER_AUTH], [x509.DNSName("redis")]))
    expired = _write(tmp_path, "expired", *_issue(ca_key, ca_cert, "nginx", [ExtendedKeyUsageOID.CLIENT_AUTH],
                                                  [x509.DNSName("nginx")], expired=True))
    # A client certificate with the right name and purpose, but from a CA the server does not trust.
    other_key = ec.generate_private_key(ec.SECP384R1())
    other_ca = (x509.CertificateBuilder().subject_name(_name("Foreign CA")).issuer_name(_name("Foreign CA"))
                .public_key(other_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(other_key, hashes.SHA384()))
    foreign = _write(tmp_path, "foreign", *_issue(other_key, other_ca, "nginx", [ExtendedKeyUsageOID.CLIENT_AUTH],
                                                  [x509.DNSName("nginx")]))

    (tmp_path / "app.py").write_text(
        "def app(environ, start_response):\n"
        "    start_response('200 OK', [('Content-Type', 'text/plain')])\n"
        "    return [b'ok']\n")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GUNICORN_")},
           "GUNICORN_TLS_CERT": server[0], "GUNICORN_TLS_KEY": server[1], "GUNICORN_TLS_CA": str(ca_file),
           "GUNICORN_WORKERS": "1", "GUNICORN_THREADS": "1"}
    proc = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "-c", str(GUNICORN_CONF), "-b", f"127.0.0.1:{port}",
         "--chdir", str(tmp_path), "app:app"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                pytest.fail(f"gunicorn exited early: {proc.stderr.read().decode()[-500:]}")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            pytest.fail("gunicorn did not start listening")
        yield {"port": port, "ca": str(ca_file), "client": client, "server_only": server_only,
               "expired": expired, "foreign": foreign}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _get(port, ca, client=None, max_version=None):
    ctx = ssl.create_default_context(cafile=ca)
    if max_version is not None:
        ctx.maximum_version = max_version
    if client:
        ctx.load_cert_chain(*client)
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx)
    try:
        conn.request("GET", "/")
        return conn.getresponse().status
    finally:
        conn.close()


# TLS 1.3 reports a rejected client certificate after the handshake, on the first read: any of these may surface.
_REFUSED = (ssl.SSLError, ConnectionError, http.client.HTTPException, OSError)


def test_live_mtls_accepts_a_valid_client_certificate_over_tls13(mtls_server):
    assert _get(mtls_server["port"], mtls_server["ca"], mtls_server["client"]) == 200
    ctx = ssl.create_default_context(cafile=mtls_server["ca"])
    ctx.load_cert_chain(*mtls_server["client"])
    with socket.create_connection(("127.0.0.1", mtls_server["port"]), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            assert tls.version() == "TLSv1.3"


def test_live_mtls_refuses_a_client_without_a_certificate(mtls_server):
    with pytest.raises(_REFUSED):
        assert _get(mtls_server["port"], mtls_server["ca"]) != 200


def test_live_mtls_refuses_a_server_auth_only_certificate_as_client(mtls_server):
    with pytest.raises(_REFUSED):
        assert _get(mtls_server["port"], mtls_server["ca"], mtls_server["server_only"]) != 200


def test_live_mtls_refuses_a_client_certificate_from_another_ca(mtls_server):
    with pytest.raises(_REFUSED):
        assert _get(mtls_server["port"], mtls_server["ca"], mtls_server["foreign"]) != 200


def test_live_mtls_refuses_an_expired_client_certificate(mtls_server):
    with pytest.raises(_REFUSED):
        assert _get(mtls_server["port"], mtls_server["ca"], mtls_server["expired"]) != 200


def test_live_mtls_refuses_tls12(mtls_server):
    with pytest.raises(_REFUSED):
        _get(mtls_server["port"], mtls_server["ca"], mtls_server["client"], max_version=ssl.TLSVersion.TLSv1_2)


def test_live_mtls_does_not_answer_plain_http(mtls_server):
    conn = http.client.HTTPConnection("127.0.0.1", mtls_server["port"], timeout=5)
    try:
        status = None
        try:
            conn.request("GET", "/")
            status = conn.getresponse().status
        except (OSError, http.client.HTTPException):
            pass
        assert status != 200
    finally:
        conn.close()
