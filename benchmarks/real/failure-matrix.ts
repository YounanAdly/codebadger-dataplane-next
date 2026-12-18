// benchmarks/real/failure-matrix.ts
/**
 * Deterministic failure matrix for Phase 3.1.
 *
 * Each row injects one failure condition with fake scanner executables or a
 * deliberately broken call. A failed/incomplete engine must never produce a
 * clean `completed` run. No real tool binaries, network or customer source are
 * used here.
 */

import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runLocalScan } from "../../src/lib/security-tools/orchestrator.ts";

export interface FailureMatrixRow {
  id: string;
  condition: string;
  engine: string;
  runStatus: string;
  scannerStatus: string;
  error: string | null;
  passed: boolean;
  detail: string;
}

interface FakeContext {
  root: string;
  binDir: string;
  targetDir: string;
}

async function withFakeEnv(
  files: Array<{ name: string; script: string }>,
  run: (context: FakeContext) => Promise<FailureMatrixRow>,
): Promise<FailureMatrixRow> {
  const root = mkdtempSync(join(tmpdir(), "codrevia-failure-matrix-"));
  const binDir = join(root, "bin");
  const targetDir = join(root, "target");
  mkdirSync(binDir, { recursive: true });
  mkdirSync(targetDir, { recursive: true });
  writeFileSync(join(targetDir, "app.py"), "import subprocess\n");
  writeFileSync(join(targetDir, "main.go"), "package main\nfunc main() {}\n");
  for (const { name, script } of files) {
    const path = join(binDir, name);
    writeFileSync(path, `#!/bin/sh\n${script}\n`);
    chmodSync(path, 0o755);
  }
  const previousToolDir = process.env.CODREVIA_TOOL_DIR;
  const previousTrivyCache = process.env.CODREVIA_TRIVY_CACHE;
  process.env.CODREVIA_TOOL_DIR = binDir;
  delete process.env.CODREVIA_TRIVY_CACHE;
  try {
    return await run({ root, binDir, targetDir });
  } finally {
    if (previousToolDir === undefined) delete process.env.CODREVIA_TOOL_DIR;
    else process.env.CODREVIA_TOOL_DIR = previousToolDir;
    if (previousTrivyCache === undefined) delete process.env.CODREVIA_TRIVY_CACHE;
    else process.env.CODREVIA_TRIVY_CACHE = previousTrivyCache;
    rmSync(root, { recursive: true, force: true });
  }
}

function row(
  id: string,
  condition: string,
  engine: string,
  summary: { status: string; scanners: Array<{ status: string; error: string | null }> },
  passed: boolean,
  detail: string,
): FailureMatrixRow {
  const scanner = summary.scanners[0];
  return {
    id,
    condition,
    engine,
    runStatus: summary.status,
    scannerStatus: scanner?.status ?? "none",
    error: scanner?.error ?? null,
    passed,
    detail,
  };
}

export async function runFailureMatrix(): Promise<FailureMatrixRow[]> {
  const rows: FailureMatrixRow[] = [];

  // 1. Missing engine binary.
  rows.push(
    await withFakeEnv([], async ({ root, targetDir }) => {
      const summary = await runLocalScan({
        targetDir,
        profile: "light",
        engines: "bandit",
        skipNative: true,
        offline: true,
        toolRoot: root,
        journalRoot: join(root, "runs"),
      });
      return row(
        "missing-binary",
        "missing",
        "bandit",
        summary,
        summary.status !== "completed" && summary.scanners[0]?.status === "unavailable",
        "requested engine binary absent; reported unavailable, run not completed",
      );
    }),
  );

  // 2. Installed engine below the descriptor minimum version.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.0.0"; exit 0; fi
echo '{"results":[]}'
exit 0`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        const error = summary.scanners[0]?.error ?? "";
        return row(
          "wrong-version",
          "wrong version",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed" && /below the minimum supported version/.test(error),
          "version below descriptor minimum rejected before analysis",
        );
      },
    ),
  );

  // 3. Malformed scanner output.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
echo "not json"
exit 1`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "invalid-output",
          "invalid output",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed",
          "non-JSON scanner output rejected as failed",
        );
      },
    ),
  );

  // 4. Timeout.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
sleep 1
echo '{"results":[]}'`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          timeoutMs: 200,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "timeout",
          "timeout",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "timeout",
          "process killed after timeout; reported timeout/failed",
        );
      },
    ),
  );

  // 5. Crash (signal-terminated process).
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
kill -9 $$`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "crash",
          "crash",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed",
          "signal-terminated scanner reported failed, not empty success",
        );
      },
    ),
  );

  // 6. Truncated/partial JSON output.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
printf '%s' '{"results":[{"filename":"app.py"'
exit 1`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "partial-output",
          "partial output",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed",
          "truncated JSON report rejected as failed",
        );
      },
    ),
  );

  // 7. Partial engine failure: one healthy engine plus one failed engine.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
echo '{"results":[],"errors":[]}'
exit 0`,
        },
        {
          name: "gosec",
          script: `if [ "$1" = "-version" ] || [ "$1" = "--version" ]; then echo "Version: 2.30.0"; exit 0; fi
echo 'broken'
exit 3`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit,gosec",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        const bandit = summary.scanners.find((scanner) => scanner.tool === "bandit");
        const gosec = summary.scanners.find((scanner) => scanner.tool === "gosec");
        return {
          id: "partial-engine-failure",
          condition: "partial",
          engine: "bandit+gosec",
          runStatus: summary.status,
          scannerStatus: `${bandit?.status ?? "none"},${gosec?.status ?? "none"}`,
          error: gosec?.error ?? null,
          passed: summary.status === "partially_completed" && bandit?.status === "no-findings" && gosec?.status === "failed",
          detail: "one engine complete, one failed; run reported partially_completed with limitation",
        };
      },
    ),
  );

  // 8. Empty output with exit 0.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
exit 0`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "bandit",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "empty-output",
          "empty output",
          "bandit",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed",
          "empty report with exit 0 is not accepted as a clean scan",
        );
      },
    ),
  );

  // 9. Unavailable runtime dependency (Go toolchain missing for gosec).
  rows.push(
    await withFakeEnv(
      [
        {
          name: "gosec",
          script: `if [ "$1" = "-version" ] || [ "$1" = "--version" ]; then echo "Version: 2.30.0"; exit 0; fi
printf '%s' '{"Issues":[],"Golang errors":{"":[{"line":0,"column":0,"error":"go command required, not found"}]}}'
exit 1`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "gosec",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "unavailable-dependency",
          "unavailable dependency",
          "gosec",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "failed" && /could not load all Go packages/.test(summary.scanners[0]?.error ?? ""),
          "gosec Go load error surfaced as failed with incomplete coverage",
        );
      },
    ),
  );

  // 10. Incompatible project (no Go packages for gosec).
  rows.push(
    await withFakeEnv(
      [
        {
          name: "gosec",
          script: `if [ "$1" = "-version" ] || [ "$1" = "--version" ]; then echo "Version: 2.30.0"; exit 0; fi
echo "No packages found" >&2
exit 1`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "gosec",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        return row(
          "incompatible-project",
          "incompatible project",
          "gosec",
          summary,
          summary.status !== "completed" && summary.scanners[0]?.status === "skipped",
          "no Go packages: engine skipped with warning, coverage explicitly incomplete",
        );
      },
    ),
  );

  // 11. Cancellation by AbortSignal.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "bandit",
          script: `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
sleep 1
echo '{"results":[]}'`,
        },
      ],
      async ({ root, targetDir }) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 100);
        try {
          const summary = await runLocalScan({
            targetDir,
            profile: "light",
            engines: "bandit",
            skipNative: true,
            offline: true,
            timeoutMs: 5000,
            signal: controller.signal,
            toolRoot: root,
            journalRoot: join(root, "runs"),
          });
          return row(
            "cancellation",
            "cancellation",
            "bandit",
            summary,
            summary.status !== "completed" && summary.scanners[0]?.status === "failed" && /cancelled/.test(summary.scanners[0]?.error ?? ""),
            "AbortSignal terminated scanner; reported cancelled/failed",
          );
        } finally {
          clearTimeout(timer);
        }
      },
    ),
  );

  // 12. Offline refusal: offline + AI is refused before any work runs.
  rows.push(
    await withFakeEnv([], async ({ root, targetDir }) => {
      let runStatus = "refused";
      let error: string | null = null;
      let passed = false;
      try {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "none",
          skipNative: true,
          offline: true,
          ai: true,
          aiConsent: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        runStatus = summary.status;
        error = summary.limitations.find((line) => /offline/.test(line)) ?? null;
      } catch (thrown) {
        error = thrown instanceof Error ? thrown.message : String(thrown);
        passed = /offline mode cannot send source code/.test(error);
      }
      return {
        id: "offline-ai-refusal",
        condition: "offline",
        engine: "ai",
        runStatus,
        scannerStatus: "not-run",
        error,
        passed: passed && runStatus !== "completed",
        detail: "offline mode refuses AI/source egress before execution",
      };
    }),
  );

  // 13. Offline missing vulnerability database: incomplete coverage is flagged.
  rows.push(
    await withFakeEnv(
      [
        {
          name: "trivy",
          script: `if [ "$1" = "--version" ]; then echo "Version: 0.77.0"; exit 0; fi
printf '%s' '{"Results":[]}'
exit 0`,
        },
      ],
      async ({ root, targetDir }) => {
        const summary = await runLocalScan({
          targetDir,
          profile: "light",
          engines: "trivy",
          skipNative: true,
          offline: true,
          toolRoot: root,
          journalRoot: join(root, "runs"),
        });
        const limitation = summary.limitations.some((line) => /trivy vulnerability database not found/.test(line));
        return row(
          "offline-missing-database",
          "offline",
          "trivy",
          summary,
          summary.status === "completed_with_warnings" && limitation && summary.scanners[0]?.status === "no-findings",
          "offline scan without local Trivy DB flagged completed_with_warnings, not clean completed",
        );
      },
    ),
  );

  return rows;
}
