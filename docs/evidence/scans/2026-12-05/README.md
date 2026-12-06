# Static-analysis and test-count evidence, 2026-12-05

Tree: branch `milestone3-srs-conformance`, HEAD d457690 (working tree, Milestone 3 conformance work included).
Host: Windows 11, Docker Desktop. Nothing on the live stack was touched.

| Tool | Version | Command | Result |
|---|---|---|---|
| Bandit | 1.9.4 (Python 3.14.3, backend `.venv`) | `cd backend && .venv/Scripts/bandit.exe -r apps config -x '*/tests/*,*/migrations/*' -f json -o bandit.json` and `-f txt -o bandit.txt` (CI scope, **no `-ll`**, so LOW findings would also show) | **0 issues** at every severity and confidence; 11,028 lines scanned; 1 line and 4 potential issues skipped by reviewed `# nosec` comments; exit code 0 (`bandit.exitcode`) |
| Semgrep | 1.186.0 (image `semgrep/semgrep:1.186.0`, the version pinned in CI) | `docker run --rm -v <repo>:/src -w /src semgrep/semgrep:1.186.0 semgrep scan --metrics=off --config p/python --config p/django --config p/owasp-top-ten --config .github/semgrep/securelearn.yml --exclude .venv --exclude node_modules --json -o /src/docs/evidence/scans/2026-12-05/semgrep.json backend` | **0 findings (0 blocking)**; 570 code rules loaded (565 community, 5 project), 165 rules ran on 197 files tracked by git (about 99.8 % of lines parsed); exit code 0 (`semgrep.exitcode`); console output in `semgrep.txt` |
| pytest (SQLite) | Python 3.14.3 | see `test-counts.txt` | **1,175 passed, 47 skipped** in 171.86 s |

Notes

* Unlike the CI job, the Semgrep run here includes `backend/**/tests/**` (the task scope excluded only `.venv`) and scans `backend/` only; the
  frontend is not covered by this evidence. Semgrep reads only git-tracked files, so untracked files are not scanned.
* The Bandit scope matches `.github/workflows/ci.yml` except that CI adds `-ll`; this run reports every severity.
* PostgreSQL count (1,172 passed) was not re-run for this evidence; see `test-counts.txt` for its source.
* The earlier scans (before and after fixes, 19 November 2026) remain in `../2026-11-19/`.
* Semgrep reported one non-blocking parse warning (partial parse of `backend/Dockerfile` because of CRLF line endings in a multi-line `RUN`); it is recorded in `semgrep.json` under `errors` and does not affect the Python results.
