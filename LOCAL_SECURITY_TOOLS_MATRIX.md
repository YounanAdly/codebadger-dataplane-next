# Local Security Tools Matrix

Date: 2026-12-14 · Host: macOS 26.0, arm64 (Apple silicon), Node 22.22.3, Python 3.9.6, no Go toolchain.

Tool cache: `<repo>/.codrevia-tools/bin` (gitignored). No global install, no shell profile change.
Discovery order: `CODREVIA_TOOL_DIR` → `<repo>/.codrevia-tools/bin` → `PATH`.

| Tool | Decision | Version installed | Licence | Offline | Database | Executes project code |
|---|---|---|---|---|---|---|
| Trivy | Adopt and installed | 0.77.0 | Apache-2.0 | yes (`--skip-db-update`) | required (vuln DB) | no |
| Gitleaks | Adopt and installed | 8.30.1 | MIT | yes | not required | no |
| OSV-Scanner | Adopt and installed | 2.7.1 | Apache-2.0 | yes (`--offline --offline-vulnerabilities`) | required (OSV DB) | no |
| Semgrep CE | Adopt as optional (not installed) | — | LGPL-2.1 | yes with a local rules path | not required | no |
| Checkov | Not installed (deferred) | — | Apache-2.0 | yes | not required | no |
| Joern | Rejected for this stage | — | Apache-2.0 | partly | not required | parses only |
| CodeQL | Not yet validated (licence) | — | proprietary | partly | yes | builds required |
| Bandit / gosec / cargo-audit / Brakeman | Not installed | — | various | yes | varies | no |

## Why each decision

**Trivy (installed).** One binary covers dependency vulnerabilities, secrets and IaC/container
misconfiguration, emits JSON, and runs fully offline once its DB is cached. It never runs code from
the target. The adapter points Trivy at the scanned directory with an explicit `--scanners` set and a
private `--cache-dir`, and runs with the cache dir as working directory, so a `trivy.yaml` inside an
untrusted repository cannot silently narrow or disable scanning.

**Gitleaks (installed).** Best-in-class secret detection with working-tree and git-history modes,
JSON reports and built-in redaction. Always invoked with `--redact`; the match value is never copied
into a finding.

**OSV-Scanner (installed).** Precise advisory matching (direct + transitive) from lockfiles and SBOMs.
When no lockfile exists it reports "no package sources found", which the adapter surfaces as a
**skipped** batch with an explicit coverage warning — never as a clean scan.

**Semgrep CE (optional).** Strong AST/taint engine, but `--config auto` downloads rules, so offline
runs need a local rules path. The adapter refuses to run offline without `--semgrep-rules` and says so.
It is not installed on this host (a pip install was not performed); the batch is reported as
`unavailable` and its coverage is listed as missing.

**Checkov (deferred).** Trivy already covers IaC misconfiguration for the languages in scope; adding a
large Python dependency tree now would duplicate coverage. Revisit when Terraform/K8s policy depth is
the limiting factor.

**Joern (rejected for this stage).** Needs a JVM plus a Code Property Graph build per project
(hundreds of MB RAM and minutes of CPU per repository). On this host free RAM measured 0.2–0.6 GB
during scans, so a CPG would not be reliable. Dataflow depth stays delegated to Semgrep when a local
rule set is available, and to Gemini contextual review in hybrid mode.

**CodeQL (not yet validated).** Requires accepting GitHub's licence terms and a compiled database per
language. Commercial eligibility must be confirmed with the customer before it can be suggested.
No download was attempted.

## Verified invocations

```
trivy fs --format json --quiet --exit-code 0 --cache-dir <cache> --scanners vuln,secret,misconfig --skip-check-update [--skip-db-update] <target>
gitleaks detect --source <target> --report-format json --report-path <tmp> --redact --exit-code 0 --log-level error [--no-git]
osv-scanner scan source --recursive --format json <target> [--offline --offline-vulnerabilities]
semgrep scan --json --quiet --metrics=off --disable-version-check --timeout 60 --config <rules|auto> .
```

## Measured behaviour on a safe fixture (2026-12-14)

Fixture: `/tmp/codrevia-fixture` (4 files, git repo, deliberate SQLi + hardcoded tokens + old lodash/minimist).

| Engine | Batch status | Findings |
|---|---|---|
| native rules | completed | 4 |
| Semgrep | skipped (not installed) | 0 |
| Trivy | completed | 10 (vuln + misconfig + secret) |
| Gitleaks | completed | 2 |
| OSV-Scanner | completed | 7 |
| correlation | completed | 16 distinct after dedupe |

Larger target `/tmp/codrevia-big` (124 TS/JS files): native 59, Trivy 1, Gitleaks 9, OSV skipped
(no lockfile), 65 after correlation; run status `completed_with_warnings`.

Resource note: free RAM measured 0.2–0.6 GB during these runs, so the resource manager serialised all
scanners (limit 1). That is the designed behaviour, not a speed defect.

## Failure behaviour tested

| Case | Result |
|---|---|
| Missing binary | batch `skipped`, scanner `unavailable`, run limitation recorded |
| Non-zero exit with no JSON | batch `failed`, error text recorded |
| Timeout | process killed (SIGKILL), batch `timeout`, never counted as success |
| Relative/missing binary path | refused before spawn (`UnsafeCommandError`) |
| Output above the cap | process killed, batch `output-overflow` |
| Offline + no OSV database | batch `skipped` with "SCA coverage is incomplete" |
| No lockfile (OSV) | batch `skipped` with an explicit coverage warning |
| Secret detected | evidence stored as `[REDACTED SECRET]` only |

## Update 2026-12-14 — Semgrep CE installed and measured

Semgrep CE **1.136.0** is now installed in an isolated venv
(`.codrevia-tools/venvs/semgrep`, symlinked to `.codrevia-tools/bin/semgrep`),
outside any global Python and with no shell profile change.

- Local rule pack added at `rules/semgrep/codrevia-local.yml` (eval, child_process.exec, innerHTML).
- Offline run verified: `--metrics=off --disable-version-check --config <local pack>` returns JSON with no network.
- Real detections on a safe fixture: 2 findings (codrevia-eval-dynamic-input, codrevia-innerhtml-from-variable).
- SARIF verified: `semgrep scan --sarif` output parsed by the existing `parseSarifFindings` -> 2 findings with file:line.
- 5 false positives found on a RegExp `.exec()` receiver and fixed in the local pack.
- OSV offline database: still unavailable, so offline SCA is reported as skipped, never clean.

Final installed set: Trivy 0.77.0, Gitleaks 8.30.1, OSV-Scanner 2.7.1, Semgrep 1.136.0.
Joern and CodeQL remain intentionally uninstalled.
