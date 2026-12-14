# Local CLI Security Engine Architecture

## Where it lives

Data Plane (`codebadger-dataplane-next`):

```
src/lib/security-tools/
  types.ts                 shared finding/scan contract
  process-runner.ts        safe spawn (arg arrays, no shell, timeout, output cap, env allow-list)
  tool-discovery.ts        binary + version discovery (.codrevia-tools/bin first, then PATH)
  registry.ts              tool descriptors, profile -> engine mapping
  resource-manager.ts      CPU/RAM/disk snapshot, concurrency plan, ordered worker pool
  normalize.ts             path anchoring, evidence re-read, redaction, CWE/severity mapping
  finding-correlator.ts    dedupe + cross-tool correlation that keeps every provenance
  local-journal.ts         durable offline journal (atomic writes, idempotent events, resume checks)
  orchestrator.ts          batch plan, failure isolation, final status
  adapters/{semgrep,trivy,gitleaks,osv-scanner}.ts

scripts/codrevia.ts        CLI (tools / scan / scan-pr / resume / status / export)
src/lib/reviewer-core/additional-security-rules/   additive rule catalog + composite scanner
```

## One finding contract

`NormalizedFinding` carries: stable fingerprint id, source, native rule id, provenance array
(tool + version + tool rule id + raw metadata), file, line, severity, confidence, CWE, CVE, CVSS,
title, description, evidence, remediation, references, validation level, package info.

Path mapping is defensive: a scanner path is resolved against the scanned root, `..` and absolute
escapes are dropped, and the cited line is re-read from the real file. A scanner cannot invent a
location, and a line that does not exist is downgraded to `potential`.

## Profiles

| Profile | Native rules | External engines | AI |
|---|---|---|---|
| `light` | yes | none | no |
| `standard` | yes | Semgrep, Trivy, Gitleaks, OSV | no |
| `deep` | yes | same + Gitleaks git history | no |
| `hybrid` | yes | same as standard | explicit only |
| `deep-hybrid` | yes | same as deep | explicit only |

`--profile` never makes every engine expensive: `light` runs the deterministic catalog only, and a
missing binary downgrades its batch instead of failing the run.

## Batch plan

```
native:rules          deterministic catalog over the whole checkout
external:semgrep      (skipped offline without --semgrep-rules)
external:trivy        dependency + secret + IaC
external:gitleaks     working tree (or git history on deep/deep-hybrid)
external:osv-scanner  lockfile/SBOM advisory matching
correlation:dedupe    merge duplicates, keep provenance (derived, not persisted)
```

A batch is only marked complete after its findings file and its `batch_completed` event are on disk.
The derived correlation batch is deliberately not persisted, so a resumed journal cannot double count.

## Failure isolation

Each batch runs in its own try/catch. A failed or skipped engine contributes a limitation entry and a
non-`completed` batch status; other batches keep their findings. Final status:

- `failed` — no batch completed;
- `partially_completed` — at least one batch failed;
- `completed_with_warnings` — everything ran but something was skipped or an AI request could not run;
- `completed` — every planned batch completed.

## CLI commands (implemented, not stubs)

```
codrevia tools list
codrevia tools doctor
codrevia tools update-db
codrevia scan <dir> [--profile p] [--offline] [--ai] [--json out] [--semgrep-rules path]
                    [--journal-dir dir] [--run-id id] [--concurrency n] [--no-native]
codrevia scan resume <run-id> <dir> [--profile p] [--offline] [--semgrep-rules path]
codrevia scan status <run-id>
codrevia scan export <run-id> [--out file]
codrevia scan-pr <dir> --base <ref> [--head <ref>] [--json out]
```

`scan export` writes a local bundle with `uploaded: false`. There is no hidden upload command and no
database credential in the CLI.

`scan-pr` scans every changed file on both sides of the range (`git show base:path` and
`git show head:path`) with the composite rule catalog, then reports introduced / fixed / pre-existing
findings. It states plainly that external scanners are not incremental.

## Process safety

- absolute binary path only, executable bit checked before spawn;
- `shell: false`, argument arrays, no string command construction;
- child environment is an allow-list (PATH, HOME, TMPDIR, proxies, `CODREVIA_TOOL_DIR`); Control Plane
  and provider secrets are never passed to a scanner;
- hard timeout kills the process; output is capped and the process killed on overflow;
- scanner reports go to a private temp dir that is removed after the run;
- no package lifecycle script, no project dependency install, no project code execution.

## Control Plane boundary

Nothing in this layer talks to the Control Plane. The run journal is local (`persistence: "local"`),
`scan status` prints that the Control Plane database does **not** contain the run, and `scan export`
produces a file for a later authenticated synchronisation step that is not implemented here.

## Update 2026-12-14 — AI layer, sync, and real database

New modules:

- `src/lib/security-tools/ai-context.ts` — repository context index, exclusions, redaction, batching.
- `src/lib/security-tools/ai-analysis.ts` — architecture / module / investigation stages, evidence validation, single-request transport.
- `src/lib/security-tools/control-plane-sync.ts` + `sync-receipt.ts` — authenticated, idempotent upload.
- Control Plane `src/app/api/cli/projects/[slug]/scans/route.ts` — create / batch / heartbeat / finalize.

New CLI surface:

```
codrevia scan <dir> --profile hybrid --ai --ai-consent [--semgrep-rules <pack>]
codrevia scan sync <run-id> --url <url> --project <slug> [--token-env NAME]
codrevia tools update-db
```

The batch plan now includes an optional `ai:review` batch between the external
scanners and correlation.
