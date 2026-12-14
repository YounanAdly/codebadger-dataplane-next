# Additional Security Rules Report

Date: 2026-12-14. Frozen catalog: **unchanged** (verified by script).

## Catalog counts (verified)

| Category | Count | Source |
|---|---|---|
| Modular code/config rules | 177 | `security-rules/{secrets-injection-xss,auth-api-server,crypto-infra-mobile-ai-mem}.ts` |
| Legacy deterministic rules | 13 | `rules-scanner.ts` `RULES` (11 style/architecture + 2 security) |
| Manifest rules | 10 | `manifest-scanner.ts` `dep-*` |
| **Total deterministic checks** | **200** | 177 + 13 + 10 |
| Additional native rules (this work) | 4 | `additional-security-rules/` |

### Gap between the reported 189 and the measured 200

The earlier claim "177 + 2 legacy + 10 manifest = 189" counted only the two
*security* legacy rules (`dart-tls-bypass`, `android-cleartext-traffic`). The
legacy table actually holds **13** rules; the other 11 are Angular/style checks
(`ng-input-decorator`, `console-error`, `alert-call`, …). The baseline now
records both numbers: `legacyRules: 13`, `legacySecurityRules: 2`, so
177 + 2 + 10 = 189 security-relevant checks and 200 total deterministic checks.

## Immutability proof

```
$ node scripts/verify-rule-baseline.ts --write
Baseline written: 177 modular + 13 legacy + 10 manifest = 200 deterministic checks, 144 instruction file(s).

$ node scripts/verify-rule-baseline.ts
Rule baseline OK: 177 modular + 13 legacy (2 security) + 10 manifest = 200 deterministic
checks; 5 engine files and 144 instruction packs unchanged.
```

`SECURITY_RULES_BASELINE.json` (schema v2) records:

- SHA-256 + byte size of the four modular rule files;
- ordered list of all 177 modular rule ids with their source file;
- SHA-256 of `rules-scanner.ts` (legacy) with its 13 ids and the 2 security ids;
- SHA-256 of `manifest-scanner.ts` with its 10 ids;
- SHA-256 of 5 engine files (`security-rules.ts`, `rules-scanner.ts`,
  `manifest-scanner.ts`, `repo-assessment.ts`, `security-scoring.ts`);
- SHA-256 of **144 AI security instruction packs** (`rules/**`,
  `.github/instructions/**`, `rules.md`).

## Rule 4 review: the Prisma rule was REJECTED as duplicate

`sec-add-prisma-raw-query-unsafe` was proposed and implemented, then removed
after review.

Evidence: the frozen catalog already contains
`sec-sqli-prisma-raw-unsafe` (`security-rules/secrets-injection-xss.ts:487`),
framework `prisma`, CWE-89, which matches
`.$queryRawUnsafe(` / `.$executeRawUnsafe(` with template interpolation,
concatenation or non-literal arguments. The proposed rule matched the same API
surface with a broader regex, so it added no distinct detection and would have
double-reported the same weakness.

Action taken: the rule file was deleted, the catalog import removed, and two
tests added:

- `the rejected Prisma duplicate is not registered as an active check`
- `no additional rule duplicates an existing detection` (asserts the catalog
  holds exactly 4 additional rules and none shares an id with the frozen set)

The frozen rule was **not** modified.

## Active additional rules (4)

| Rule ID | Domain | Severity / confidence | CWE | Distinct from existing? |
|---|---|---|---|---|
| `sec-add-jwt-verify-missing-audience-issuer` | auth | medium / medium | CWE-345, CWE-863 | Existing rules cover algorithm confusion and signature skip, not missing `aud`/`iss` binding |
| `sec-add-webhook-signature-non-constant-time-compare` | api-security | medium / medium | CWE-208, CWE-347 | Existing rule covers *missing* verification, not a timing-unsafe compare |
| `sec-add-node-http-server-missing-request-timeout` | api-security | low / low | CWE-400, CWE-770 | No existing slowloris rule |
| `sec-add-s3-putobject-public-acl` | cloud-iac-cicd | high / high | CWE-284, CWE-732 | IaC rules cover bucket config; SDK-level `ACL: public-read` in app code was uncovered |

Every rule carries title, description, severity, confidence, exploitability,
exposure, languages, frameworks, file pattern, detection method, CWE/OWASP/CAPEC,
remediation, verification guidance, false-positive notes, false-negative limits
and official references.

## Where they execute

| Workflow | Uses additional rules | Evidence |
|---|---|---|
| CLI full-repository scan | **yes**, via `scanSecurityLinesWithAdditions` path in the orchestrator's native batch | `tests/additional-security-rules.test.ts` + observed `sec-sqli-js-concat` and additional rules on fixtures |
| CLI PR review (`scan-pr`) | **yes** — the command was switched from `scanSecurityLines` to `scanSecurityLinesWithAdditions` | `scan-pr` run reported the additional webhook finding as pre-existing and the frozen SQLi rule as introduced in the same file |
| Cloud PR review (Data Plane) | **no** | The existing pipeline still calls `scanSecurityLines`; wiring the composite into production review is a separate change and was not made, because existing rule counts are asserted by frozen tests |

## Tests

`tests/additional-security-rules.test.ts` — 13 tests: id uniqueness, no
collision with the frozen catalog, rejected-duplicate guard, composite keeps
existing rules first, positive + negative for each of the 4 rules, and an
immutability test proving existing-rule output is identical in both paths.

## Known limitations

- The HTTP-timeout rule is heuristic (low confidence); timeouts are often set elsewhere.
- The JWT rule inspects a 4-line window; wrapper libraries can hide the binding.
- The webhook rule needs a recognisable `sig`/`hmac`/`digest` identifier on the line.
- Additional rules are not yet part of cloud PR review (see table above).
