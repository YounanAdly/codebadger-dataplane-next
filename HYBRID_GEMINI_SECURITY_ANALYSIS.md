# Hybrid Gemini Security Analysis

Date: 2026-12-14. Model default: `gemini-3.1-pro-preview` (existing `gemini-model.ts`).

## Status summary

| Item | State |
|---|---|
| Provider path | **Implemented** (reuses `provider-transport.ts`, one request, no retry) |
| Repository context index | **Implemented** (`src/lib/security-tools/ai-context.ts`) |
| Architecture stage | **Implemented** |
| Module batches with cross-file context | **Implemented** |
| Scanner-finding investigation | **Implemented** |
| Gap-discovery prompt (rules the catalog misses) | **Implemented** |
| Evidence validation | **Implemented** (`validateAiFinding`) |
| Secret redaction + file exclusions | **Implemented** |
| Explicit authorization gate | **Implemented** (`--ai-consent`) |
| Failure isolation (local findings kept) | **Implemented** |
| Live Gemini request | **NOT EXECUTED** — no `GEMINI_API_KEY` on this host |
| Unit/integration tests with injected transport | **6 tests pass** |

## Why no live call

`GEMINI_API_KEY` is absent from the shell and the Data Plane has no `.env`. The
Control Plane `.env` holds platform keys only. No live request was made and none
is claimed.

## Code layout

```
src/lib/security-tools/ai-context.ts     index, exclusions, redaction, batching
src/lib/security-tools/ai-analysis.ts    staged analysis, validation, transport seam
```

### Stage A/B — architecture and security map

Sends **no raw code**: languages, frameworks, file count, entry-point list and
config file names only. Returns `{summary, trustBoundaries, sensitiveOperations}`.
A failure here is recorded but does not stop module review; a credential failure
(401/403/no key) stops the whole AI stage immediately.

### Stage C/F — module review with gap discovery

Files are grouped by directory neighbourhood into batches bounded by
8 files / 60 000 characters / 12 batches. Each prompt carries the architecture
summary plus the instruction to report authorization, tenant-isolation,
business-logic and "state change without guard" gaps that deterministic rules
miss.

### Stage D/E — scanner-finding investigation

Up to 25 local findings plus the related files are sent with a request to mark
each finding `confirmed | uncertain | false_positive` and to report any extra
vulnerability on the same code path. Assessments are stored separately; a
disagreement never deletes a scanner finding.

## Evidence validation

`validateAiFinding()` checks, for every AI finding:

1. the path resolves inside the scanned checkout (traversal rejected);
2. the line number exists in the real file;
3. the cited `evidence` text appears on that line.

A missing file or line drops the finding and records it in `droppedFindings`.
Non-matching evidence downgrades the finding to `potential`. Tests cover the
invented-file, invented-line and evidence-mismatch cases.

## Privacy controls

| Control | Implementation |
|---|---|
| Consent required | `runLocalScan` skips AI unless `aiConsent` is true; `runAiAnalysis` refuses without `consent` |
| Offline is absolute | `--offline --ai` throws before any batch starts |
| Secret files excluded | `.env*`, `*.pem`, `*.key`, `id_rsa*`, `.npmrc`, `credentials.json`, lockfiles, VCS/build dirs |
| Values redacted | `redactSecrets()` on every file before it enters a batch |
| Transmission record | `ai-transmission.json` in the run directory: model, stage results, file list with byte counts, dropped findings |
| No retry / no fallback | single `sendProviderRequest` per stage (proved by a test asserting one fetch on HTTP 500) |

## Failure behaviour (tested)

- Transport throws on the architecture stage → AI status `failed`, zero AI
  findings, exactly 2 calls (architecture + one module batch), no retry.
- Transport returns invalid JSON → stage `failed`, other stages continue.
- AI stage fails during a full scan → batch `ai:review` is `failed`, the run
  status becomes `completed_with_warnings`, and every local scanner finding is
  preserved.

## To verify live operation later

```bash
export GEMINI_API_KEY=...            # never stored in the repo
node scripts/codrevia.ts scan /path/to/repo \
  --profile hybrid --ai --ai-consent --json report.json
```

Then check `ai-transmission.json` and the `ai:review` batch in the run. Until a
key is present, live execution remains **unverified**.
