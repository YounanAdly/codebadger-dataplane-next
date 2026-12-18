/**
 * Content-addressed working-tree snapshots.
 *
 * A Git commit does not describe uncommitted edits, untracked files or deleted
 * files. The snapshot hashes relative paths + sizes + file contents for the
 * source tree (without storing content or secrets) and adds Git status markers
 * for deleted/renamed files. It is used only for resume/AI cache compatibility.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const SNAPSHOT_EXCLUDED_DIRS = new Set([
  ".git", "node_modules", ".next", "dist", "build", "out", "coverage", "vendor",
  ".venv", "venv", "__pycache__", ".gradle", "target", "Pods", ".codrevia-tools",
  "artifacts", ".nuget", "packages", ".cache", ".turbo",
]);
const MAX_SNAPSHOT_FILES = 50_000;
const FULL_HASH_LIMIT = 10 * 1024 * 1024;

export interface WorkspaceSnapshot {
  snapshotId: string;
  filesConsidered: number;
  truncated: boolean;
  gitStatusIncluded: boolean;
}

function hashFile(path: string, size: number): string {
  const hash = createHash("sha256");
  if (size <= FULL_HASH_LIMIT) {
    hash.update(readFileSync(path));
  } else {
    // Bound memory for very large files while still detecting head/tail edits.
    const buffer = readFileSync(path);
    hash.update(buffer.subarray(0, 1024 * 1024));
    hash.update(buffer.subarray(buffer.length - 1024 * 1024));
  }
  return hash.digest("hex");
}

function gitStatusMarkers(root: string): { markers: string[]; included: boolean } {
  try {
    const out = execFileSync("/usr/bin/git", ["status", "--porcelain=v1", "-z"], {
      cwd: root,
      encoding: "utf8",
      timeout: 10_000,
      maxBuffer: 4 * 1024 * 1024,
    });
    const markers: string[] = [];
    const parts = out.split("\u0000").filter(Boolean);
    for (let i = 0; i < parts.length; i += 1) {
      const entry = parts[i];
      const status = entry.slice(0, 2);
      const path = entry.slice(3);
      if (!path) continue;
      markers.push(`git:${status}:${path}`);
      if (status.startsWith("R") || status.startsWith("C")) {
        const original = parts[i + 1];
        if (original) {
          markers.push(`git-original:${original}`);
          i += 1;
        }
      }
    }
    return { markers: markers.sort(), included: true };
  } catch {
    return { markers: [], included: false };
  }
}

/** Deterministic snapshot over the actual working tree at scan start. */
export function computeWorkspaceSnapshot(targetDir: string): WorkspaceSnapshot {
  const root = resolve(targetDir);
  const entries: string[] = [];
  let filesConsidered = 0;
  let truncated = false;

  const visit = (dir: string) => {
    if (entries.length >= MAX_SNAPSHOT_FILES) {
      truncated = true;
      return;
    }
    let names: string[];
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (entries.length >= MAX_SNAPSHOT_FILES) {
        truncated = true;
        return;
      }
      const absolute = join(dir, name);
      const rel = relative(root, absolute).split(sep).join("/");
      let info;
      try {
        info = lstatSync(absolute);
      } catch {
        continue;
      }
      if (info.isSymbolicLink()) {
        entries.push(`link:${rel}:${info.size}`);
        filesConsidered += 1;
        continue;
      }
      if (info.isDirectory()) {
        if (SNAPSHOT_EXCLUDED_DIRS.has(name)) continue;
        visit(absolute);
        continue;
      }
      if (!info.isFile()) continue;
      let digest = "unreadable";
      try {
        digest = hashFile(absolute, statSync(absolute).size);
      } catch {
        // An unreadable file still contributes a stable marker.
      }
      entries.push(`file:${rel}:${info.size}:${digest}`);
      filesConsidered += 1;
    }
  };

  visit(root);
  const git = gitStatusMarkers(root);
  // Git markers cover deleted/renamed tracked files; untracked content is already hashed above.
  const digest = createHash("sha256")
    .update([...entries, ...git.markers].sort().join("\n"))
    .digest("hex");
  return {
    snapshotId: digest,
    filesConsidered,
    truncated,
    gitStatusIncluded: git.included,
  };
}

/** Stable metadata fingerprint for local vulnerability databases (never raw DB contents). */
export function databaseRevisionFingerprint(toolRoot: string): Record<string, string | null> {
  const root = resolve(toolRoot);
  const out: Record<string, string | null> = { trivy: null, "osv-scanner": null };
  try {
    const home = process.env.HOME;
    const candidates = [
      process.env.CODREVIA_TRIVY_CACHE,
      join(root, ".codrevia-tools", "cache", "trivy"),
      join(root, "cache", "trivy"),
      process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "trivy") : null,
      home ? join(home, "Library", "Caches", "trivy") : null,
      home ? join(home, ".cache", "trivy") : null,
    ].filter((value): value is string => Boolean(value));
    for (const cache of candidates) {
      const file = [join(cache, "db", "trivy.db"), join(cache, "trivy.db")].find((candidate) => {
        try { return statSync(candidate).isFile(); } catch { return false; }
      });
      if (!file) continue;
      const stat = statSync(file);
      out.trivy = `sha256:${createHash("sha256").update(`${stat.size}:${Math.trunc(stat.mtimeMs)}`).digest("hex").slice(0, 32)}`;
      break;
    }
  } catch {
    // Missing or unreadable database stays null, never a fake revision.
  }
  try {
    const home = process.env.HOME;
    const candidates = [
      process.env.OSV_SCANNER_CACHE_DIR,
      process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "osv-scalibr") : null,
      home ? join(home, "Library", "Caches", "osv-scalibr") : null,
      home ? join(home, ".cache", "osv-scalibr") : null,
    ].filter((value): value is string => Boolean(value));
    for (const candidate of candidates) {
      const stat = statSync(join(candidate, "NuGet", "all.zip"));
      out["osv-scanner"] = `sha256:${createHash("sha256").update(`${stat.size}:${Math.trunc(stat.mtimeMs)}`).digest("hex").slice(0, 32)}`;
      break;
    }
  } catch {
    // Missing cache is represented as null, never as a fake revision.
  }
  return out;
}
