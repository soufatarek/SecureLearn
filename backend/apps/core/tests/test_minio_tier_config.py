"""WP7c (D44): static guards for the MinIO warm tier files under deploy/ and docker-compose.yml.

No YAML parser is a dependency, so the compose file is checked as text. Skipped where deploy/ is absent (the backend
image does not ship it). The live behaviour (Object Lock, AccessDenied, restore) is evidenced in
docs/evidence/2026-12-05-minio-object-lock.md.
"""

import datetime
import json
import os
import stat
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[4]
COMPOSE = REPO / "docker-compose.yml"
MINIO_DIR = REPO / "deploy" / "minio"
TRANSFER = REPO / "deploy" / "backup" / "mc-transfer.sh"
SH = shutil.which("sh")

pytestmark = pytest.mark.skipif(not (COMPOSE.is_file() and MINIO_DIR.is_dir()), reason="needs the repository deploy/ tree")


def _service_block(name):
    text = COMPOSE.read_text(encoding="utf-8")
    match = re.search(rf"^  {re.escape(name)}:.*?(?=^  [a-z][a-z0-9-]*:|^[a-z]+:)", text, re.S | re.M)
    assert match, f"service {name} not found"
    return match.group(0)


def test_backup_writer_policy_has_no_delete_retention_or_admin_actions():
    policy = json.loads((MINIO_DIR / "backup-writer-policy.json").read_text(encoding="utf-8"))
    actions = {a for st in policy["Statement"] for a in st["Action"]}
    assert actions == {"s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration",
                       "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"}
    assert all(st["Effect"] == "Allow" for st in policy["Statement"])
    resources = {r for st in policy["Statement"] for r in st["Resource"]}
    assert resources == {"arn:aws:s3:::securelearn-backups", "arn:aws:s3:::securelearn-backups/*"}


def test_lifecycle_expires_after_35_days():
    rule = json.loads((MINIO_DIR / "lifecycle.json").read_text(encoding="utf-8"))["Rules"][0]
    assert rule["Expiration"]["Days"] == 35 and rule["NoncurrentVersionExpiration"]["NoncurrentDays"] == 1


def test_images_are_pinned_by_digest():
    assert re.search(r"^FROM cgr\.dev/chainguard/minio:latest-dev@sha256:[0-9a-f]{64}$",
                     (MINIO_DIR / "Dockerfile").read_text(encoding="utf-8"), re.M)
    for svc in ("minio-init", "mc-backup"):
        assert re.search(r"image: cgr\.dev/chainguard/minio-client:latest-dev@sha256:[0-9a-f]{64}", _service_block(svc))


def test_init_creates_a_compliance_locked_bucket_and_never_echoes_secrets():
    init = (MINIO_DIR / "init.sh").read_text(encoding="utf-8")
    assert "mb --ignore-existing --with-lock" in init
    assert "retention set --default compliance 30d" in init
    assert "set -eu" in init
    assert not re.search(r"echo[^\n]*\$\(cat /run/secrets", init)


def test_minio_tier_is_private_and_isolated_to_the_storage_network():
    text = COMPOSE.read_text(encoding="utf-8")
    assert re.search(r"^  storage: \{internal: true\}", text, re.M)
    for svc in ("minio", "minio-init", "mc-backup"):
        block = _service_block(svc)
        assert "networks: [storage]" in block and "ports:" not in block
        assert "cap_drop: [ALL]" in block or "<<: *hardening" in block
    for svc in ("backend", "worker", "nginx", "redis", "postgres"):
        block = _service_block(svc)
        assert not re.search(r"networks:[^\n]*\bstorage\b", block) and not re.search(r"^\s+storage:", block, re.M), svc
    assert 'MINIO_BROWSER: "off"' in _service_block("minio")


def test_root_credential_is_mounted_only_into_minio_and_minio_init():
    for svc in ("mc-backup", "backend", "worker", "migrate", "nginx", "redis", "postgres", "test"):
        assert "minio_root_" not in _service_block(svc), svc
    assert "minio_backup_secret_key" not in _service_block("minio")


@pytest.mark.skipif(not (SH and TRANSFER.is_file()), reason="needs sh and mc-transfer.sh")
@pytest.mark.parametrize("rel", ["../etc/passwd", "dumps/../x", "wal/x.gpg", "dumps/a b", "/etc/passwd", "dumps/", "dumps/x/y"])
def test_mc_transfer_rejects_unsafe_paths_before_touching_credentials(rel):
    result = subprocess.run([SH, str(TRANSFER), "put", rel], capture_output=True, text=True, timeout=30)
    assert result.returncode == 2 and "refusing path" in result.stderr


@pytest.mark.skipif(not (SH and TRANSFER.is_file()), reason="needs sh and mc-transfer.sh")
def test_mc_transfer_needs_a_command_and_a_path():
    assert subprocess.run([SH, str(TRANSFER), "put"], capture_output=True, text=True, timeout=30).returncode == 2
    assert subprocess.run([SH, str(TRANSFER)], capture_output=True, text=True, timeout=30).returncode == 2


def test_init_never_puts_a_secret_on_a_command_line():
    """The backup-writer secret reaches `mc admin user add` on stdin; no mc command line carries a secret."""
    for line in (MINIO_DIR / "init.sh").read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        for segment in line.split("|"):
            if "$MC" in segment:
                assert "secret_key" not in segment and "root_password" not in segment, line
    init = (MINIO_DIR / "init.sh").read_text(encoding="utf-8")
    assert re.search(r"printf '%s\\n%s\\n' .*minio_backup_secret_key.*\| \$MC admin user add warm >/dev/null", init)
    assert "Object locking 'COMPLIANCE' is configured for 30DAYS." in init


# --------------------------------------------------------------------------- mc-transfer.sh with a stub mc
STUB_MC = r"""#!/bin/sh
echo "$*" >> "$STUB_LOG"
case "$*" in
  *"retention info --default"*) echo "$STUB_DEFAULT" ;;
  *"retention info --json"*) printf '{"mode":"%s","until":"%s","urlpath":"x","status":"success","error":null}\n' "${STUB_MODE:-COMPLIANCE}" "$STUB_UNTIL" ;;
  *"ls --versions"*) echo "v1 listing" ;;
  *) : ;;
esac
"""


# Even if a PATH stub is bypassed, scripts must never reach the real (live) Docker daemon.
DOCKER_ISOLATION = {
    "COMPOSE_PROJECT": "securelearn-stubtest",
    "COMPOSE_PROJECT_NAME": "securelearn-stubtest",
    "DOCKER_HOST": "tcp://127.0.0.1:1",
}


@pytest.fixture
def transfer_env(tmp_path):
    (tmp_path / "bin").mkdir()
    mc = tmp_path / "bin" / "mc"
    mc.write_text(STUB_MC, encoding="utf-8", newline="\n")
    mc.chmod(mc.stat().st_mode | stat.S_IEXEC)
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "minio_backup_access_key").write_text("AK", encoding="utf-8")
    (secrets / "minio_backup_secret_key").write_text("SK", encoding="utf-8")
    (tmp_path / "backup" / "dumps").mkdir(parents=True)
    (tmp_path / "backup" / "dumps" / "a.gpg").write_bytes(b"x")
    (tmp_path / "restore").mkdir()
    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}", "SECRETS_DIR": str(secrets),
           "BACKUP_ROOT": str(tmp_path / "backup"), "RESTORE_ROOT": str(tmp_path / "restore"),
           "STUB_LOG": str(tmp_path / "calls.log"), "STUB_UNTIL": until,
           "STUB_DEFAULT": "Object locking 'COMPLIANCE' is configured for 30DAYS.", **DOCKER_ISOLATION}
    return tmp_path, env


def _transfer(env, *args):
    return subprocess.run([SH, str(TRANSFER), *args], capture_output=True, text=True, timeout=60, env=env)


def _calls(tmp):
    log = tmp / "calls.log"
    return log.read_text(encoding="utf-8") if log.exists() else ""


needs_transfer = pytest.mark.skipif(not (SH and TRANSFER.is_file()), reason="needs sh and mc-transfer.sh")


@needs_transfer
def test_put_succeeds_when_the_lock_is_long_enough(transfer_env):
    tmp, env = transfer_env
    result = _transfer(env, "put", "dumps/a.gpg")
    assert result.returncode == 0, result.stderr
    assert "cp " in _calls(tmp)


@needs_transfer
def test_put_exits_3_when_the_object_lock_is_too_short(transfer_env):
    tmp, env = transfer_env
    env["STUB_UNTIL"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    result = _transfer(env, "put", "dumps/a.gpg")
    assert result.returncode == 3 and "lock ends too soon" in result.stderr


@needs_transfer
def test_put_exits_3_when_the_object_is_not_compliance(transfer_env):
    _, env = transfer_env
    env["STUB_MODE"] = "GOVERNANCE"
    assert _transfer(env, "put", "dumps/a.gpg").returncode == 3


@needs_transfer
@pytest.mark.parametrize("default", ["Object locking 'COMPLIANCE' is configured for 1DAYS.",
                                     "Object locking 'GOVERNANCE' is configured for 30DAYS.",
                                     "Object locking 'COMPLIANCE' is configured for 29DAYS.",
                                     "no default retention", ""])
def test_put_refuses_before_uploading_when_the_bucket_default_is_weak(transfer_env, default):
    tmp, env = transfer_env
    env["STUB_DEFAULT"] = default
    result = _transfer(env, "put", "dumps/a.gpg")
    assert result.returncode == 3
    assert " cp " not in " " + _calls(tmp)  # nothing was uploaded


@needs_transfer
@pytest.mark.parametrize("rel", ["dumps/a\nb", "dumps/a\n\nb", "dumps/.", "dumps/a/", "base", "dumps/a;rm", "dumps/$(x)"])
def test_mc_transfer_rejects_odd_paths_including_newlines(transfer_env, rel):
    _, env = transfer_env
    result = _transfer(env, "put", rel)
    assert result.returncode == 2 and "refusing path" in result.stderr


@needs_transfer
def test_get_with_a_version_id_fetches_that_version_of_the_dump_only(transfer_env):
    tmp, env = transfer_env
    vid = "5491c97f-b9d5-45f5-a0ae-b177fa3162c4"
    assert _transfer(env, "get", "--version-id", vid, "dumps/a.gpg").returncode == 0
    calls = _calls(tmp).splitlines()
    assert sum(f"--version-id {vid}" in c for c in calls) == 1 and any("a.gpg.sig" in c for c in calls)


@needs_transfer
@pytest.mark.parametrize("vid", ["null", "../x", "5491C97F-B9D5-45F5-A0AE-B177FA3162C4", "5491c97f", "5491c97f-b9d5-45f5-a0ae-b177fa3162c4x"])
def test_get_rejects_malformed_version_ids(transfer_env, vid):
    _, env = transfer_env
    assert _transfer(env, "get", "--version-id", vid, "dumps/a.gpg").returncode == 2


# --------------------------------------------------------------------------- replicate_warm and the nightly job (stub docker)
BASH = (str(Path(SH).with_name("bash.exe")) if SH and Path(SH).with_name("bash.exe").exists() else shutil.which("bash")) if SH else None
BACKUP_DIR_SCRIPTS = REPO / "deploy" / "backup"

FAKE_DOCKER = r"""#!/bin/bash
echo "docker $*" >> "$FAKE_LOG"
case "$*" in
  "rm -f "*) exit 0 ;;
  *" run "*) [ -n "${FAKE_SLEEP:-}" ] && exec sleep "$FAKE_SLEEP"; exit "${FAKE_RUN_RC:-0}" ;;
  *record_backup_event*) echo "$*" | sed 's/.*--kind/kind/' >> "$FAKE_EVENTS"; exit 0 ;;
  *exec*) head -c 4000 /dev/urandom; exit 0 ;;
esac
"""

needs_bash = pytest.mark.skipif(not (BASH and (BACKUP_DIR_SCRIPTS / "common.sh").is_file()), reason="needs bash and the backup scripts")


@pytest.fixture
def stub_docker(tmp_path):
    (tmp_path / "bin").mkdir()
    d = tmp_path / "bin" / "docker"
    d.write_text(FAKE_DOCKER, encoding="utf-8", newline="\n")
    d.chmod(d.stat().st_mode | stat.S_IEXEC)
    backups = tmp_path / "backups"
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}", "BACKUP_ENV_FILE": (tmp_path / "none.env").as_posix(),
           "COMPOSE_DIR": tmp_path.as_posix(), "BACKUP_DIR": backups.as_posix(), "GPG_RECIPIENT": "x@example.invalid",
           "WARM_TIER": "1", "FAKE_LOG": str(tmp_path / "docker.log"), "FAKE_EVENTS": str(tmp_path / "events.log"),
           **DOCKER_ISOLATION}
    return tmp_path, env


def _replicate(env, *files):
    script = f'. "{BACKUP_DIR_SCRIPTS / "common.sh"}"; rc=0; replicate_warm "$@" || rc=$?; echo "rc=$rc"'
    out = subprocess.run([BASH, "-c", script, "bash", *files], capture_output=True, text=True, timeout=60, env=env)
    return int(re.search(r"rc=(\d+)", out.stdout).group(1)), out.stderr


@needs_bash
@pytest.mark.parametrize("run_rc, expected", [(0, 0), (1, 1), (3, 3)])
def test_replicate_warm_returns_the_upload_status(stub_docker, run_rc, expected):
    tmp, env = stub_docker
    env["FAKE_RUN_RC"] = str(run_rc)
    rc, err = _replicate(env, (tmp / "backups" / "dumps" / "a.gpg").as_posix())
    assert rc == expected
    assert ("copied to warm tier" in err) == (expected == 0)
    assert "mc-backup put dumps/a.gpg" in (tmp / "docker.log").read_text()  # absolute path stripped to the REL


@needs_bash
def test_replicate_warm_is_skipped_when_disabled(stub_docker):
    tmp, env = stub_docker
    env["WARM_TIER"] = "0"
    rc, err = _replicate(env, (tmp / "backups" / "dumps" / "a.gpg").as_posix())
    assert rc == 0 and "warm tier disabled" in err and not (tmp / "docker.log").exists()


@needs_bash
@pytest.mark.skipif(os.name == "nt", reason="timeout/exec sleep semantics are exercised on Linux CI")
def test_replicate_warm_times_out_and_removes_the_named_container(stub_docker):
    tmp, env = stub_docker
    env.update(WARM_TIMEOUT="1", FAKE_SLEEP="30")
    rc, err = _replicate(env, (tmp / "backups" / "dumps" / "a.gpg").as_posix())
    assert rc in (124, 137) and "timed out" in err
    assert re.search(r"docker rm -f mc-backup-\d+", (tmp / "docker.log").read_text())


@needs_bash
@pytest.mark.skipif(not shutil.which("gpg"), reason="needs gpg")
@pytest.mark.parametrize("run_rc", [0, 1])
def test_nightly_exit_code_follows_the_warm_tier_but_the_local_dump_is_recorded_ok(stub_docker, run_rc):
    tmp, env = stub_docker
    home = Path(tempfile.mkdtemp(prefix="gp"))  # short path: gpg-agent socket paths are length-limited
    env["GNUPGHOME"] = (subprocess.run([str(Path(BASH).with_name("cygpath.exe")), "-u", str(home)], capture_output=True, text=True).stdout.strip()
                        if os.name == "nt" else home.as_posix())  # Git for Windows gpg wants an MSYS path
    # run gpg through bash so gpg-agent is on PATH (Git for Windows) exactly as the scripts under test see it
    keygen = ('gpg --batch --passphrase "" --quick-generate-key nightly-test ed25519 cert,sign never && '
              'fpr=$(gpg --list-keys --with-colons nightly-test | awk -F: \'$1=="fpr"{print $10; exit}\') && '
              'gpg --batch --passphrase "" --quick-add-key "$fpr" cv25519 encr never && echo "FPR=$fpr"')
    gen = subprocess.run([BASH, "-c", keygen], capture_output=True, text=True, env=env, timeout=120)
    assert gen.returncode == 0, gen.stderr
    fpr = re.search(r"FPR=([0-9A-F]+)", gen.stdout).group(1)
    env.update(GPG_RECIPIENT=fpr, BACKUP_SIGNING_KEY=fpr, FAKE_RUN_RC=str(run_rc))
    result = subprocess.run([BASH, str(BACKUP_DIR_SCRIPTS / "pg-dump-nightly.sh")], capture_output=True, text=True, timeout=120, env=env)
    events = (tmp / "events.log").read_text()
    assert result.returncode == run_rc, result.stderr
    assert "kind dump --status ok" in events and "kind dump --status failed" not in events
    assert ("kind warm_copy --status ok" in events) == (run_rc == 0)
    assert ("kind warm_copy --status failed" in events) == (run_rc != 0)
