"""Helpers for run_dast.sh (stdlib only; run with python -I).

  summarize.py redact <out-dir> <env-file>...   replace every secret value found in the env files (and the values of
                                                SL_PASSWORD/SL_TOTP_SEED from the environment) by [redacted:sha256[:12]]
  summarize.py summary <out-dir> <json: run facts>   write SUMMARY.md from the junit XML and the ZAP JSON report
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

RISKS = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}


def mask(value: str) -> str:
    return f"[redacted:{hashlib.sha256(value.encode()).hexdigest()[:12]}]"


def secrets_from(env_files: list[str]) -> list[str]:
    values = set()
    for name in env_files:
        for line in pathlib.Path(name).read_text(encoding="utf-8").splitlines():
            _, _, value = line.partition("=")
            if value:
                values.add(value)
                values.update(part.split("=", 1)[1] for part in value.split("; ") if "=" in part)
    for var in ("SL_PASSWORD", "SL_TOTP_SEED"):
        if os.environ.get(var):
            values.add(os.environ[var])
    return sorted((v for v in values if len(v) >= 8), key=len, reverse=True)


def redact(out_dir: pathlib.Path, env_files: list[str]) -> None:
    secrets = secrets_from(env_files)
    jwt = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
    count = 0
    for path in out_dir.rglob("*"):
        if not path.is_file() or path.name == "auth.env" or path.suffix in (".png", ".gz"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        new = text
        for secret in secrets:
            new = new.replace(secret, mask(secret))
        new = jwt.sub(lambda m: mask(m.group(0)), new)
        if new != text:
            path.write_text(new, encoding="utf-8")
            count += 1
    print(f"redacted {len(secrets)} secret values in {count} files")


def junit_rows(out_dir: pathlib.Path) -> list[tuple[str, str]]:
    rows = []
    root = ET.parse(out_dir / "pytest-junit.xml").getroot()
    for case in root.iter("testcase"):
        outcome = "PASS"
        if case.find("failure") is not None or case.find("error") is not None:
            outcome = "FAIL"
        elif case.find("skipped") is not None:
            outcome = "SKIP"
        rows.append((f"{case.get('classname', '').split('.')[-1]}::{case.get('name')}", outcome))
    return rows


def summary(out_dir: pathlib.Path, facts: dict) -> None:
    rows = junit_rows(out_dir)
    passed = sum(1 for _, o in rows if o == "PASS")
    lines = [f"# DAST run summary {facts['date']}", "",
             f"* Commit: `{facts.get('commit', 'unknown')}` (working tree may hold uncommitted WP6 files)",
             f"* Target: isolated Compose project `{facts['project']}` (settings `config.settings.demo`), "
             f"reached as `{facts['base_url']}` with Host/Origin `https://localhost:8443`",
             f"* Access-token TTL: pytest run {facts['ttl_default']}; ZAP run {facts['ttl_zap']} "
             "(D41: `DEMO_JWT_ACCESS_TTL_SECONDS=3600`, test environment only, so one active scan stays authenticated; "
             "production caps it at 900 s)",
             f"* ZAP image: `{facts['zap_image']}`", "",
             f"## pytest ({passed} of {len(rows)} passed)", "", "| Test | Result |", "|---|---|"]
    lines += [f"| `{name}` | {outcome} |" for name, outcome in rows]
    zap = out_dir / "zap" / "zap-report.json"
    lines += ["", "## ZAP active scan alert counts by risk", ""]
    if zap.exists():
        data = json.loads(zap.read_text(encoding="utf-8"))
        counts: dict[str, int] = {}
        alerts = []
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                risk = RISKS.get(str(alert.get("riskcode")), "?")
                counts[risk] = counts.get(risk, 0) + 1
                alerts.append((risk, alert.get("name"), alert.get("pluginid"), alert.get("count", "?")))
        lines += ["| Risk | Alerts |", "|---|---|"]
        lines += [f"| {r} | {counts.get(r, 0)} |" for r in ("High", "Medium", "Low", "Informational")]
        lines += ["", "| Risk | Alert | Plugin | Instances |", "|---|---|---|---|"]
        order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
        lines += [f"| {r} | {n} | {p} | {c} |" for r, n, p, c in sorted(alerts, key=lambda a: order.get(a[0], 9))]
        lines += ["", "Triage of every alert: see `ZAP-TRIAGE.md` in this directory."]
    else:
        lines.append("No ZAP report was produced.")
    lines += ["", "## Evidence files", ""]
    for path in sorted(out_dir.rglob("*")):
        if path.is_file():
            lines.append(f"* `{path.relative_to(out_dir).as_posix()}` ({path.stat().st_size} bytes)")
    lines += ["", "## Secret scan", "", facts.get("secret_scan", "not run")]
    (out_dir / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    command = sys.argv[1]
    target = pathlib.Path(sys.argv[2])
    if command == "redact":
        redact(target, sys.argv[3:])
    elif command == "summary":
        summary(target, json.loads(sys.argv[3]))
    else:
        sys.exit("unknown command")
