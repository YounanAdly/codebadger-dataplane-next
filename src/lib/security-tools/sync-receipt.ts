// src/lib/security-tools/sync-receipt.ts
/**
 * Local record of a successful upload.
 *
 * A receipt is written only AFTER the Control Plane accepted the create call,
 * so its presence means the remote run exists. It never claims more than the
 * server confirmed: batch/finalize failures are stored in `errors`.
 */

import { writeFileSync, renameSync } from "node:fs";

export interface SyncReceipt {
  schema: "codrevia.sync-receipt.v1";
  runId: string;
  remoteRunId: string;
  url: string;
  project: string;
  syncedAt: string;
  batchesSynced: number;
  findingsSynced: number;
  created: boolean;
  errors: string[];
}

export function atomicWriteJson(path: string, value: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", "utf8");
  renameSync(tmp, path);
}
