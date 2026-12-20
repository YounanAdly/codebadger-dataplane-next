import { existsSync, readFileSync, writeFileSync, unlinkSync, openSync, closeSync, constants, mkdirSync } from "node:fs";
import { join } from "node:path";
import { homedir, hostname } from "node:os";

export interface RunLockMetadata {
  pid: number;
  hostname: string;
  acquiredAt: string;
  runId: string;
}

export class RunLockError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RunLockError";
  }
}

function lockRoot(journalRoot?: string): string {
  return journalRoot ?? process.env.CODREVIA_JOURNAL_DIR ?? join(homedir(), ".codrevia", "runs");
}

function lockPath(runId: string, journalRoot?: string): string {
  return join(lockRoot(journalRoot), runId, ".run-lock");
}

function runDir(runId: string, journalRoot?: string): string {
  return join(lockRoot(journalRoot), runId);
}

function isProcessAlive(pid: number): boolean {
  if (pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function acquireRunLock(runId: string, journalRoot?: string): RunLockMetadata {
  const path = lockPath(runId, journalRoot);
  const dir = runDir(runId, journalRoot);

  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }

  const metadata: RunLockMetadata = {
    pid: process.pid,
    hostname: hostname(),
    acquiredAt: new Date().toISOString(),
    runId,
  };

  // Try to create the lock file atomically
  try {
    const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o644);
    writeFileSync(fd, JSON.stringify(metadata, null, 2));
    closeSync(fd);
    return metadata;
  } catch (err: any) {
    if (err.code !== "EEXIST") {
      throw new RunLockError(`Failed to acquire run lock: ${err.message}`);
    }
  }

  // Lock file exists - check if the owner is still alive
  let existing: RunLockMetadata | null = null;
  try {
    existing = JSON.parse(readFileSync(path, "utf8")) as RunLockMetadata;
  } catch {
    existing = null;
  }

  if (existing) {
    // Verify the lock belongs to the same run
    if (existing.runId !== runId) {
      throw new RunLockError(`Lock file belongs to a different run: ${existing.runId}`);
    }

    // Check hostname: a lock from another hostname is never removed based only on local PID checks
    if (existing.hostname !== hostname()) {
      // Different hostname - cannot verify PID liveness locally; fail closed
      throw new RunLockError(
        `Run ${runId} is locked on a different host (${existing.hostname}); cannot verify or remove remotely`
      );
    }

    // Check if the owner process is still alive
    if (isProcessAlive(existing.pid)) {
      // Owner is still running - fail closed
      throw new RunLockError(
        `Run ${runId} is already locked by PID ${existing.pid} on ${existing.hostname} (acquired ${existing.acquiredAt})`
      );
    }

    // Owner is dead - stale lock. Remove it.
    try {
      unlinkSync(path);
    } catch {
      throw new RunLockError(`Failed to remove stale lock for run ${runId}`);
    }

    // Retry acquisition
    try {
      const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o644);
      writeFileSync(fd, JSON.stringify(metadata, null, 2));
      closeSync(fd);
      return metadata;
    } catch (err: any) {
      throw new RunLockError(`Failed to acquire run lock after stale removal: ${err.message}`);
    }
  }

  // Corrupt lock file - fail closed
  throw new RunLockError(`Corrupt or unreadable lock file for run ${runId}; manual recovery required`);
}

export function releaseRunLock(runId: string, metadata: RunLockMetadata, journalRoot?: string): void {
  const path = lockPath(runId, journalRoot);
  if (!existsSync(path)) return;

  let existing: RunLockMetadata | null = null;
  try {
    existing = JSON.parse(readFileSync(path, "utf8")) as RunLockMetadata;
  } catch {
    return; // Can't read - don't touch
  }

  // Only release our own lock
  if (existing.pid !== metadata.pid || existing.acquiredAt !== metadata.acquiredAt) {
    // Not our lock - don't touch it
    return;
  }

  try {
    unlinkSync(path);
  } catch {
    // Ignore - may already be removed
  }
}

export function isRunLocked(runId: string, journalRoot?: string): boolean {
  const path = lockPath(runId, journalRoot);
  if (!existsSync(path)) return false;

  try {
    const existing = JSON.parse(readFileSync(path, "utf8")) as RunLockMetadata;
    return isProcessAlive(existing.pid);
  } catch {
    return true; // Corrupt lock - treat as locked (fail closed)
  }
}
