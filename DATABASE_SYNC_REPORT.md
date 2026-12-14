# Database Persistence and Synchronization Report

Date: 2026-12-14. **Verified end to end against a real PostgreSQL database.**

## What was built

Control Plane (new file, nothing else changed):

```
src/app/api/cli/projects/[slug]/scans/route.ts
```

One authenticated endpoint with four idempotent actions:

| Action | Writes | Idempotency |
|---|---|---|
| `create` | `WebhookRun` (`eventType: cli:scan`) + `ReviewPlanCheckpoint` + timeline event | key `cli:scan:create:<requestId>` on `ReviewRunEvent` |
| `batch` | `ReviewBatchCheckpoint` (encrypted payload) + `ReviewFinding` rows + timeline event | upsert on `(project, repository, prNumber, revision, checkpointType, batchIndex)`; findings use `@@unique([runId, fingerprint])` with `skipDuplicates` |
| `heartbeat` | `lastHeartbeatAt` + timeline event | unique per call |
| `finalize` | terminal status, finding count, duration, error | key `cli:finalize` |

Auth: the existing CLI bearer token (`requireCliAuth`, `cb_cli_...`, hashed in
`CliToken`) plus `authorizeProject(ctx, {slug}, "VIEW")`. The client supplies a
**project slug**, never a trusted project id, and cannot write into a project
its user cannot access. No database credential exists in the CLI.

Data Plane (new client):

```
src/lib/security-tools/control-plane-sync.ts   sync client (single attempt per action)
src/lib/security-tools/sync-receipt.ts         atomic receipt writer
scripts/codrevia.ts                            codrevia scan sync <run-id>
```

## Test environment

- Local PostgreSQL 16.15 (Homebrew), database `codrevia_cli_test`
  (created for this test; the production Neon URL was never used).
- Schema applied with `prisma db push` (the repo has no migrations folder).
- Control Plane dev server on `http://127.0.0.1:3011` with the local
  `DATABASE_URL`, `SESSION_PASSWORD`, `ENV_ENCRYPTION_KEY`.
- Seeded: company `cli-test-co`, user `cli-tester`, project `cli-demo`, one CLI
  token scoped to that user.

## Evidence

### Sync of a 4-file-fixture run, executed twice

```
[sync] creating run crv-20261214T100126-fc5030 on http://127.0.0.1:3011
remote run: cmxn3vpdi00019kbsbab6spyv (created)
batches: 5  findings: 20
sync complete

[sync] creating run crv-20261214T100126-fc5030 on http://127.0.0.1:3011
remote run: cmxn3vpdi00019kbsbab6spyv (already existed)
batches: 5  findings: 20
sync complete
```

### Row counts after both syncs (no duplicates)

```
runs|1  events|7  checkpoints|5  findings|20  plans|1
duplicate fingerprints: (none)
```

### Run row

```
id                        status       findings  batchesTotal  batchesCompleted  revision
cmxn3vpdi00019kbsbab6spyv interrupted  20        5             5                 14712a99...
```

(The `interrupted` value came from an early status mapping; it was fixed to map
`completed_with_warnings → success` before the next run.)

### Second run (hybrid profile, resumed, then synced)

```
remote run: cmxn4834000299kbstrtsl2kz (created)
batches: 5  findings: 70

runs       2
events    14
checkpoints 10
findings  90
plans      2
run 2: status success, findings 70, batches 5/5
```

### Sync receipt written locally

```json
{
  "schema": "codrevia.sync-receipt.v1",
  "runId": "crv-20261214T101339-56b629",
  "remoteRunId": "cmxn4834000299kbstrtsl2kz",
  "batchesSynced": 5,
  "findingsSynced": 70,
  "created": true,
  "errors": []
}
```

## Guarantees demonstrated

| Requirement | Evidence |
|---|---|
| Real run row created | 2 `WebhookRun` rows, `eventType = cli:scan` |
| Batch plan persisted | 2 `ReviewPlanCheckpoint` rows |
| Each completed batch persisted | 10 `ReviewBatchCheckpoint` rows (5 per run), payload encrypted (`enc:v1:...`) |
| Findings persisted | 90 `ReviewFinding` rows, unique per `(runId, fingerprint)` |
| Checkpoints / timeline | 14 `ReviewRunEvent` rows in sequence order |
| Heartbeat + failure state | route updates `lastHeartbeatAt`; failed batches sync with `status: failed` and an error string |
| Explicit resume | CLI `scan resume` reuses completed batches (see durable report) |
| Explicit sync | `scan sync` only runs when called with `--url` + token; no implicit upload |
| Idempotent | second sync created no rows and returned the same run id |
| No DB credentials in CLI | CLI sends a bearer CLI token only |

## Not implemented

- Batch-level lease/fencing ownership for CLI runs (the review pipeline owns its
  leases; a CLI run is a single writer by construction).
- Dashboard rendering of `cli:scan` runs: the rows exist and follow the existing
  schema, but the dashboard views were not changed or visually checked.
- Resume-from-server for CLI runs (the local journal is the resume source).
