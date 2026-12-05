"""WP7a (D42): deploy/scripts/gen-internal-certs.sh guards (CA never overwritten, offline CA key, --check rules).

Runs the real script against a scratch directory inside the repository root (the script only accepts plain names there)
and removes it afterwards. Skipped where `sh`, `openssl` or the script itself is absent (the backend image has no deploy/).
"""

import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[4]
SCRIPT = REPO / "deploy" / "scripts" / "gen-internal-certs.sh"
SH = shutil.which("sh")

pytestmark = pytest.mark.skipif(not (SH and shutil.which("openssl") and SCRIPT.is_file()),
                                reason="needs sh, openssl and deploy/scripts/gen-internal-certs.sh")


@pytest.fixture
def certdir():
    name = f"zz-certtest-{uuid.uuid4().hex[:8]}"
    path = REPO / name
    try:
        yield name, path / "tls" / "internal"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _run(name, *args):
    return subprocess.run([SH, str(SCRIPT), name, *args], cwd=REPO, capture_output=True, text=True, timeout=120)


def _serial(path):
    out = subprocess.run(["openssl", "x509", "-in", str(path), "-noout", "-serial"], capture_output=True, text=True)
    return out.stdout.strip()


def test_creates_a_verifying_chain_and_check_passes(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    assert _run(name, "--check").returncode == 0
    assert (d / "ca.key").stat().st_size > 0


def test_existing_ca_is_never_overwritten(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    before = (d / "ca.crt").read_bytes()
    (d / "redis.crt").unlink()
    assert _run(name).returncode == 0
    assert (d / "ca.crt").read_bytes() == before


def test_offline_ca_key_blocks_issuing_but_not_a_complete_set(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    ca_before = (d / "ca.crt").read_bytes()
    (d / "ca.key").unlink()
    again = _run(name)  # nothing to issue: succeeds without creating a new CA
    assert again.returncode == 0 and not (d / "ca.key").exists()
    assert (d / "ca.crt").read_bytes() == ca_before
    (d / "minio.crt").unlink()
    blocked = _run(name)
    assert blocked.returncode == 1
    assert "ca.key is offline; mount it to issue leaves" in blocked.stderr
    assert (d / "ca.crt").read_bytes() == ca_before and not (d / "ca.key").exists()


def test_ca_key_without_ca_crt_is_refused_with_no_changes(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    (d / "ca.crt").unlink()
    (d / "redis.crt").unlink()
    snapshot = {p.name: p.read_bytes() for p in d.iterdir()}
    refused = _run(name)
    assert refused.returncode == 1 and "ca.crt is missing" in refused.stderr
    assert {p.name: p.read_bytes() for p in d.iterdir()} == snapshot  # no new CA, no leaf issued
    renew = _run(name, "--renew", "backend")
    assert renew.returncode == 1 and (d / "backend.crt").exists()


def test_renew_keeps_the_ca_and_changes_the_leaf(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    ca, old = (d / "ca.crt").read_bytes(), _serial(d / "redis.crt")
    assert _run(name, "--renew", "redis").returncode == 0
    assert (d / "ca.crt").read_bytes() == ca and _serial(d / "redis.crt") != old
    (d / "ca.key").unlink()
    refused = _run(name, "--renew", "redis")
    assert refused.returncode == 1 and (d / "redis.crt").exists()  # nothing was deleted


def test_check_rejects_a_server_leaf_carrying_client_auth(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    shutil.copy(d / "backend.crt", d / "redis.crt")  # backend has clientAuth and the wrong SAN for redis
    shutil.copy(d / "backend.key", d / "redis.key")
    result = _run(name, "--check")
    assert result.returncode == 1
    assert "redis must not carry clientAuth" in result.stderr and "lacks SAN DNS:redis" in result.stderr


def test_check_rejects_a_certificate_from_another_ca(certdir):
    name, d = certdir
    assert _run(name).returncode == 0
    other_name = f"{name}-other"
    try:
        assert _run(other_name).returncode == 0
        other = REPO / other_name / "tls" / "internal"
        shutil.copy(other / "nginx-client.crt", d / "nginx-client.crt")
        shutil.copy(other / "nginx-client.key", d / "nginx-client.key")
        result = _run(name, "--check")
        assert result.returncode == 1 and "does not verify against ca.crt" in result.stderr
    finally:
        shutil.rmtree(REPO / other_name, ignore_errors=True)
