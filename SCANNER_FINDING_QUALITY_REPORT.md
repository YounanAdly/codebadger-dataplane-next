# Scanner Finding Quality Report

Date: 2026-12-14. Two real runs are analysed. No secret value is printed.

## Run A — 4-file fixture, online (`/tmp/codrevia-fixture`)

Engines: Trivy 0.77.0, Gitleaks 8.30.1, OSV-Scanner 2.7.1, native rules.
Semgrep was not installed at that moment (batch `unavailable`).

| Stage | Raw findings |
|---|---|
| Trivy (vuln + secret + misconfig) | 10 |
| Gitleaks (working tree) | 2 |
| OSV-Scanner (lockfile) | 7 |
| Native rules | 6 |
| **Raw total** | **25** (measured scanner total in the report: 19 + 6 native) |
| Merged/deduplicated | −9 |
| **Final** | **16** |

How the 16 were produced from the raw output:

- 3 duplicates were merged by the correlator: Trivy and OSV reported the same
  lodash 4.17.15 advisories (`CVE-2020-8203`, `CVE-2021-23337`,
  `CVE-2020-28500`) on `package-lock.json`; the merged finding keeps both
  provenances and the highest severity.
- Gitleaks hits on `src/secrets.js` and `src/db.js` were merged with the native
  secret rules on the same lines; evidence stays `[REDACTED SECRET]`.
- Result: 8 dependency advisories (lodash, minimist), 3 secret findings, 1 JWT
  finding, 4 misconfiguration/secret findings from Trivy.

Severity: critical 4, high 7, medium 1. Evidence validation: **16/16 confirmed**
(every cited line exists in the checkout).

## Run B — 124-file repository (`/tmp/codrevia-big`), Semgrep narrowed

| Engine | Raw | Status |
|---|---|---|
| Native rules | 60 | completed |
| Semgrep 1.136.0 (local rules) | 0 | completed |
| Trivy | 1 | completed |
| Gitleaks | 9 | completed |
| OSV-Scanner | 0 | skipped (no lockfile) |
| **Raw total** | **70** | |
| After correlation | **66** | |

Severity: critical 15, high 36, medium 15. Evidence validation: 66/66 confirmed.

### Where the 66 findings sit

| Location | Count | Assessment |
|---|---|---|
| `src/lib/reviewer-core/security-rules/**` | 54 | **False positives by construction** — the rule catalog contains its own patterns and example strings, so scanning the catalog matches itself. Not a rule defect; a targeting problem (see recommendation) |
| `tests/**` | 9 | Expected: fixtures contain deliberate vulnerable snippets |
| `src/evil.js`, `src/leak.js` | 2 | **True positives** (planted SQLi + leaked token) |
| other `src/**` | 1 | True positive (dependency/manifest finding) |

### False positives found and fixed

The first Semgrep run reported 5 findings of
`codrevia-child-process-shell-string` on `RegExp.exec()` calls
(`TOKEN.exec(code)`, `regex.exec(diff)`, `fpRe.exec(...)`). Cause: my local
Semgrep rule used `$CP.exec($CMD)`, which also matches a `RegExp` receiver.

Fix applied to **my** rule (not a frozen rule):

```yaml
pattern-either:
  - pattern: child_process.exec($CMD)
  - pattern: require("child_process").exec($CMD)
  - pattern: require('child_process').exec($CMD)
```

Re-run: Semgrep findings on that repo dropped from 6 to 0, and the run total
from 71 to 66. That is a measured reduction of 5 false positives (7.6% of the
run) with no loss of true positives.

### Recommendation (not implemented)

Add a default exclusion for `**/security-rules/**` and `**/rules-scanner.ts`
when the scanned project *is* a rule catalog, or expose
`--exclude <glob>`. Changing the native rules to avoid self-matching is
forbidden by the freeze, and a blanket exclusion would hide real findings in
projects that legitimately ship rule files.

## Confidence summary across all runs

| Metric | Run A | Run B |
|---|---|---|
| Confirmed evidence (line exists) | 16/16 | 66/66 |
| Potential (line missing/changed) | 0 | 0 |
| Findings with merged provenance | 3 | 5 |
| Duplicate suppression | 9 | 4 |
| False positives identified | 0 | 54 (catalog self-match) + 5 (fixed Semgrep rule) |
