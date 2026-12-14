# Codrevia Data Plane: security remediation reporting

**12 December 2026 (UTC) | Implementation and local verification**

## Executive summary

The Data Plane now publishes a separate security section for records that the existing review has already labeled `security`. Reported severity, reviewer confidence, validation status and remediation priority are distinct. The GitHub and Azure DevOps dashboard pages let reviewers prepare an evidence-backed Markdown draft without sending their decisions to a service.

This is a reporting change. No customer repository, incident evidence, confirmed customer findings or approved fixes were supplied. Nothing here identifies the cause of a breach, validates an actual fix or measures detection coverage. No scanner, security rule, model prompt, review verdict policy or control-plane validation workflow was changed.

## What changed in the actual reporting path

| Area | Before | Now |
| --- | --- | --- |
| Published summary | The active path showed two examples per file and left out records without a file from that list. | A separate security table lists the report ID, severity, source, location or review-level scope, supplied rule and title. It includes third and later items in a file. |
| Source and severity | The GitHub inline footer could be the only attribution. A high-only verdict could say critical violations were found. | The active renderer takes provenance from the producing collection, not generated text. The verdict label no longer assumes a critical finding. Unrecognized ratings reaching the formatter are unrated. |
| Duplicates | Repeated entries were hard to reconcile with the overall count. | The security list groups identical reporting records. The overall badge still counts the supplied findings. A different source, location, text or recommendation can produce a different reference. |
| Inline evidence | GitHub single-line payloads in the job adapter could omit the line. The dashboard used a diff offset as a file line. Azure showed only the right side. | Single lines and ranges use file coordinates. Original GitHub lines and Azure pre-change positions are labeled. Records without valid positive lines are not attached to an invented line; they remain in the summary. |
| Recommendations | Advice rejected as a native suggestion could disappear. | For security records, supplied advice that cannot be a native patch is presented as non-clickable text. The existing suggestion check still gates replacement blocks. This is not verification that the recommendation is correct. |
| Incomplete reports | With a summary but no inline comments, the detail page could claim a clean review. A missing summary hid available comments. | The report shows summary counts and live comment counts separately, warns on missing evidence or disagreement and keeps available comments visible. Unknown and zero differ. |
| Remediation decisions | No Data Plane worksheet or downloadable decision record. | The reviewer can document evidence, cause, impact, correction, verification and confidence, then export a draft with counts, limits and next actions. |

### Scope and integration

- **GitHub and Azure DevOps:** PR summaries and inline formatting, plus a common dashboard report. The GitHub push check also receives the common summary. Existing branding, provider fingerprints and summary markers are retained.
- **GitLab:** the existing merge-request note receives the same summary. This does not add a GitLab dashboard or inline publisher.
- **Data boundaries:** only an explicit `security` category (case-insensitive, trimmed) qualifies. There is no inference from keywords, file types or severity. This work adds no issue-specific remediation claims. The local CLI response contract is unchanged.
- **Identity:** `SEC-` plus 12 hexadecimal SHA-256 characters identifies the supplied source, location, rule fields, title, severity, explanation, description and suggestion. It is a compact content reference, not proof of authorship, a global case number or a substitute for the reviewed revision.
- **Legacy reviews:** when a security table was never published, explicitly labeled inline items can populate a draft with a limitation notice. Old provider/thread IDs serve as fallback references. A new table takes precedence over live comments, which may span revisions.

## Using the reviewer draft

Open **Dashboard > Pull Request Reviews > Review > Security report**. Expand an item to see the rule and source. When the reference matches an inline comment, **View inline comment** opens its explanation and any supplied advice. Enter only approved notes and redacted references, not credentials, raw evidence or customer data.

| Reviewer decision | Required inputs | Priority |
| --- | --- | --- |
| Pending (default) | None. Severity alone never confirms an item. | Unassessed |
| Confirmed | Evidence reference. A score also requires five complete ratings. | 0-100 or Unassessed |
| Resolved | Evidence reference, corrective action and verification record. | Not applicable |
| Dismissed | Evidence reference for the decision. | Not applicable |

Confidence is a separate reviewer selection: Unverified, Low, Medium or High. A missing required reference prevents export of a claimed decision. The UI checks that the required text exists; it cannot authenticate or independently validate that text.

**Download Markdown** creates `codrevia-pr-<number>-security.md`. Scored open items come first. The file includes the reported revision where available, counts by status and severity, data limitations, decision notes, factor values and next actions. Raw patches and discussion bodies are not automatically copied into the draft. The draft lives in the current page only. Reloading clears it. There is no server-side write, synchronization or automatic publication of reviewer notes.

## Remediation priority

This is a local prioritization heuristic, **not CVSS, EPSS or the probability of exploitation**. For an open, confirmed item with an evidence reference, select each rating from 0 to 4:

| Factor | 0 | 1 | 2 | 3 | 4 |
| --- | --- | --- | --- | --- | --- |
| Technical impact | None | Minor | Moderate | Major | Severe |
| Business criticality | None | Low | Moderate | High | Essential |
| Confirmed customer impact | None | Minor | Moderate | Major | Severe |
| Remediation urgency | None | Planned | Soon | Urgent | Immediate |
| Compensating control effectiveness | None | Limited | Partial | Strong | Full |

`priority = 5 * (technical + business + customer + urgency + 4 - controls)`

The first four ratings increase priority. Stronger documented controls reduce it. Each factor contributes up to 20 points. Zero is an explicit assessment; missing or invalid input does not yield a number. Severity and confidence do not enter the equation. No business context is inferred from the model or the code.

### Before and after: fictional examples only

1. A PR summary reports four records, three labeled security, one with no file. Only three inline comments are available. **Before:** a reader relying on inline locations could miss the unlocated item. **After:** the summary lists three security rows, including a review-level row. The dashboard separately reports four overall findings and three comments and shows a limitation.
2. An existing high-severity item has no confirmed business context. **Before:** severity was the principal signal. **After:** it starts Pending / Unverified / Unassessed. A reviewer confirms it with a reference and supplies ratings `3, 4, 2, 4, 1`. The resulting priority is `5 * (3 + 4 + 2 + 4 + 4 - 1) = 80/100`. Removing any rating returns it to Unassessed. Recording a verified resolution removes it from the open priority list.

## Verification

**14 passed, 0 failed, 0 skipped** in the focused Node run. The inputs are synthetic records, not vulnerability tests.

```sh
node --test --test-reporter=spec tests/security-report.test.ts tests/branding.test.ts tests/review-telemetry.test.ts
node_modules/.bin/next typegen
node_modules/.bin/tsc --noEmit --incremental false
```

- Ten new report tests cover the output handoff, source attribution, duplicates, missing lines, range coordinates, both inline formats, code indentation, plain advice, older records, escaped table cells, zero and partial data, a 500-record size case, score boundaries and invalid inputs, and decision/export requirements. The remaining four checks cover branding, summary counts and existing telemetry.
- Application and separate strict TypeScript checks for the changed tests passed. The initial missing `LayoutProps` type was resolved by generating Next route types; no layout change was needed.
- An isolated Next.js 16.3.5 Webpack build passed for `/dashboard`, `/dashboard/pr/[number]`, `/api/webhook`, `/api/azure-webhook`, `/api/review-worker` and `/api/local-review`. This was not a deployment or an unrestricted full build.
- An offline browser fixture used the actual report components with fictional data. Checks covered evidence gating, an unassessed draft becoming 80/100, Arabic text in the generated Markdown, resolution and dismissal requirements, the matching inline anchor, a 360 px layout and reset on reload. The test inspected the generated browser Blob without writing to the user's downloads directory.
- The sample provider table was parsed as GitHub-flavored Markdown. All three listed IDs matched the exported draft. No live provider or customer account was used.
- All six new TypeScript/TSX files passed ESLint. Across the modified pre-existing code/tests, the baseline went from 77 errors and 9 warnings to 64 errors and 4 warnings, with no new diagnostic messages. The repository is **not lint-clean**. The remaining diagnostics are in seven existing files, chiefly explicit `any`.

## Sources used and their limits

| Publisher and reference | Application |
| --- | --- |
| NIST, [SSDF 1.1, SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final), February 2022, RV.2 and RV.3 | Separate a corrective decision from an established root cause. This is process guidance, not evidence of a particular cause. |
| NIST, [SP 800-40 Rev. 4](https://csrc.nist.gov/pubs/sp/800/40/r4/final), April 2022 | Keep a record of verification distinct from the proposed change. Patch-management guidance does not establish a particular release was fixed. |
| NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), April 2025 | Keep incident evidence and causal attribution separate from a PR finding. |
| OWASP, [SAMM v2 Defect Management](https://owaspsamm.org/model/implementation/defect-management/), living guidance | Separate reviewer decisions from unvalidated reports. No maturity or conformance claim is made. |
| FIRST, [CVSS v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide), document 1.2 | Technical severity is not business risk. The five-factor formula is a Codrevia reporting choice, not a FIRST scoring method. |

## Limits and follow-up

- A review covers supplied changes, not an entire system. The report flags known provider-side input limits; absence of the flag does not guarantee complete input. The GitHub detail view reads one page of up to 100 items per comment collection and warns when a next page is advertised.
- The security table has a 30,000-byte row budget. A shortened list states how many records were shown. The dashboard warns if it cannot reconstruct the reported row count. The separate general-file summary has a 14,000-byte row budget and the AI narrative is limited to 2,500 characters.
- Live comments can change or disappear. No authenticated historical snapshot, customer comparison or live end-to-end publication was tested. Future work could add authenticated persistence of reviewer decisions and complete provider-history paging, with explicit permission and retention rules.
- No customer-specific remediation was researched or verified because no documented case was supplied. Reviewers must confirm applicability against the affected product, version and release. No production data, deployment, credentials, package manifests or database schemas were modified.

## Files changed

| Path | Purpose |
| --- | --- |
| [README](README.md) | Dashboard workflow and data handling. |
| [This report](SECURITY_REMEDIATION_IMPROVEMENTS_REPORT.md) | Implementation, verification and limitations. |
| [Security report](src/lib/security-report.ts) | New: bounded table, locations, severity and round-trip formatting. |
| [Remediation](src/lib/remediation.ts) | New: reviewer decisions, priority and Markdown export. |
| [Review parser](src/lib/dashboard/review.ts) | New: reconcile the published summary with live comments. |
| [Shared report view](src/components/review-report.tsx) | New: common dashboard display and empty states. |
| [Reviewer worksheet](src/components/remediation-report.tsx) | New: browser-only assessment and download. |
| [Branding](src/lib/branding.ts) | Read verdict and totals from the report header. |
| [Review execution](src/lib/reviewer-core/ai-review.ts) | Route completed results through the shared presentation function. |
| [Review renderer](src/lib/reviewer-core/review-runner.ts) | Source attribution, content IDs, summaries and inline text. |
| [Job runner](src/lib/review-jobs/runner.ts) | Pass known revision and scope metadata to reporting. |
| [GitHub provider](src/lib/providers/github.ts) | Share the inline renderer and line payload builder. |
| [GitHub job](src/lib/review-jobs/github-job.ts) | Use single-line/range coordinates and report input limits. |
| [GitLab job](src/lib/review-jobs/gitlab-job.ts) | Report input truncation in the existing summary. |
| [Azure job](src/lib/review-jobs/azure-job.ts) | Pass scope limitations and publish the previously rendered comments. |
| [Push webhook](src/app/api/webhook/route.ts) | Use commit revision, input scope and matching inline comments. |
| [Azure dashboard adapter](src/lib/dashboard/azure.ts) | Read positions and surface missing thread evidence. |
| [Dashboard](src/app/dashboard/page.tsx) | Shared totals and neutral unknown states. |
| [GitHub detail](<src/app/dashboard/pr/[number]/page.tsx>) | File locations, provider links and shared report. |
| [Azure detail](<src/app/dashboard/pr/[number]/azure-detail.tsx>) | Shared report and inline evidence. |
| [Branding tests](tests/branding.test.ts) | Header parsing regression. |
| [Report tests](tests/security-report.test.ts) | New: synthetic reporting and scoring tests. |
