# Durable CLI Execution Report

## Journal design

Layout (default `~/.codrevia/runs`, override with `--journal-dir` or `CODREVIA_JOURNAL_DIR`):

```
<runId>/meta.json            identity, profile, commit, fingerprint, status, persistence:"local"
<runId>/events.jsonl         append-only events with stable ids
<runId>/batches/<id>.json    normalized findings of one completed batch
```

Guarantees implemented:

- **Atomic writes** — every JSON file is written to `<file>.<pid>.tmp` then renamed.
- **Idempotent events** — an event id that already exists is dropped, so replaying a completion cannot
  duplicate anything.
- **Completion ordering** — findings are persisted first, then the `batch_completed` event. Without the
  event a batch is not "completed", and `readJournal` refuses to count its findings.
- **Torn-line tolerance** — a truncated last line from a hard kill is skipped; that batch simply reruns.
- **No false claims** — `meta.persistence` is always `"local"`, and `scan status` prints that the
  Control Plane database does not contain the run.

## Observed end-to-end run (2026-12-14)

Target `/tmp/codrevia-big` (124 TS/JS files, one planted GitHub token).

### 1. Clean run

```
native:rules        completed  findings=59
external:semgrep    skipped    (not installed)
external:trivy      completed  findings=1
external:gitleaks   completed  findings=9
external:osv-scanner skipped   (no lockfile)
correlation:dedupe  completed  findings=65
status: completed_with_warnings
```

### 2. Interrupted run (SIGKILL after 2 s)

```
[batch] native:rules: completed
[batch] external:semgrep: skipped
# process killed here
```

`scan status` on the journal:

```
Completed batches: native:rules
Findings: 59
Persistence: local (the Control Plane database does NOT contain this run)
```

### 3. Explicit resume

```
node scripts/codrevia.ts scan resume crv-...f2adc8 /tmp/codrevia-big --journal-dir /tmp/jr2
[batch] native:rules: completed (reused)
[batch] external:trivy: completed
[batch] external:gitleaks: completed
[batch] external:osv-scanner: skipped
[batch] correlation:dedupe: completed
Resumed ...: completed_with_warnings, 65 finding(s).
```

The resumed run produced the same 65 findings as the uninterrupted run: reused batches keep their
saved findings. (An earlier build silently dropped resumed findings from the final result; that defect
was found during this work and fixed before the run above.)

### 4. Resume refusal after a new commit

```
error: cannot resume run crv-...f2adc8: commit changed: journal 5a71aa5a... vs current 395856e0...
```

Resume also refuses when the rule-catalog fingerprint, the profile, or any tool version changed.

## What is reused vs new

**Reused (unchanged):** the Control Plane run model, leases, fencing tokens, checkpoints, execution
timeline and the `/api/ingest/review-*` endpoints. No schema change, no API change, no Control Plane
edit was made.

**New (local only):** the offline journal above. It is a strictly local artifact for CLI runs where no
Control Plane run row exists.

## Not implemented

- Authenticated synchronisation of a local journal into a Control Plane run (`scan sync` does not
  exist; `scan export` writes a local, explicitly-not-uploaded bundle).
- Batch-level heartbeats against a Control Plane lease from the CLI (the review pipeline already has
  `renewLease`; the CLI does not own a run row yet).
- Dashboard progress for CLI runs (the Control Plane does not know about them).

These gaps are stated rather than simulated.

## Update 2026-12-14 — Control Plane persistence proven

The local journal is no longer the only destination. `codrevia scan sync` writes a
real `cli:scan` run into the Control Plane: run row, encrypted batch checkpoints,
per-finding rows and an ordered timeline. Two syncs of the same run produced zero
duplicate rows. Full evidence: `DATABASE_SYNC_REPORT.md`.

Resume now also carries the AI flags, so a resumed hybrid run keeps the same
profile and consent state.
