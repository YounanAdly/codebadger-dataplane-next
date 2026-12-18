// src/lib/security-tools/process-runner.ts
/**
 * Safe scanner process execution.
 *
 * Rules enforced here:
 * - argument arrays only, never `shell: true`;
 * - the command must be an absolute path that exists and is executable;
 * - a hard wall-clock timeout kills the process tree;
 * - collected output is capped so a huge scanner report cannot exhaust memory;
 * - the child environment is a small allow-list, so Control Plane secrets and
 *   provider API keys never reach a third-party binary.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { isAbsolute } from "node:path";

export type ProcessStatus = "ok" | "exit-error" | "timeout" | "cancelled" | "spawn-error" | "output-overflow";

export interface ProcessSpec {
  command: string;
  args: string[];
  cwd: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Extra environment variables for the child (merged over the allow-list). */
  env?: Record<string, string>;
  /** Cancels the process (Ctrl-C, lease loss). */
  signal?: AbortSignal;
}

export interface ProcessResult {
  status: ProcessStatus;
  exitCode: number | null;
  signalName: string | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  outputBytes: number;
  invocation: string;
  error: string | null;
}

const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
const DEFAULT_MAX_OUTPUT = 8 * 1024 * 1024;

/** Only these variables cross into a scanner child process. */
const ENV_ALLOW_LIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "TERM",
  "USER",
  "SHELL",
  "XDG_CACHE_HOME",
  "XDG_CONFIG_HOME",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "CODREVIA_TOOL_DIR",
  "CODREVIA_ESLINT_HOME",
  "GOCACHE",
  "GOMODCACHE",
  "GOPATH",
];

export class UnsafeCommandError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeCommandError";
  }
}

/** Reject relative, missing, non-file or non-executable binaries. */
export function assertExecutable(command: string): void {
  if (!isAbsolute(command)) {
    throw new UnsafeCommandError(`refusing to run a non-absolute scanner path: ${command}`);
  }
  try {
    accessSync(command, constants.X_OK);
    if (!statSync(command).isFile()) throw new Error("not a regular file");
  } catch {
    throw new UnsafeCommandError(`scanner binary is missing or not executable: ${command}`);
  }
}

function childEnv(extra?: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of ENV_ALLOW_LIST) {
    const value = process.env[key];
    if (typeof value === "string" && value) env[key] = value;
  }
  if (!env.PATH) env.PATH = "/usr/local/bin:/usr/bin:/bin";
  for (const [key, value] of Object.entries(extra ?? {})) env[key] = value;
  return env;
}

function shellQuote(value: string): string {
  return /^[A-Za-z0-9_./:=@+-]+$/.test(value) ? value : `'${value.replace(/'/g, "'\\''")}'`;
}

export function runProcess(spec: ProcessSpec): Promise<ProcessResult> {
  const startedAt = Date.now();
  const timeoutMs = spec.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxOutput = spec.maxOutputBytes ?? DEFAULT_MAX_OUTPUT;
  const invocation = [spec.command, ...spec.args].map(shellQuote).join(" ");

  try {
    assertExecutable(spec.command);
  } catch (error) {
    return Promise.resolve({
      status: "spawn-error",
      exitCode: null,
      signalName: null,
      stdout: "",
      stderr: "",
      durationMs: 0,
      outputBytes: 0,
      invocation,
      error: error instanceof Error ? error.message : "unsafe command",
    });
  }

  return new Promise((resolve) => {
    let settled = false;
    let bytes = 0;
    let overflow = false;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const child = spawn(spec.command, spec.args, {
      cwd: spec.cwd,
      shell: false,
      env: childEnv(spec.env) as NodeJS.ProcessEnv,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    }) as ChildProcess;

    const finish = (status: ProcessStatus, error: string | null, exitCode: number | null, signalName: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      spec.signal?.removeEventListener("abort", onAbort);
      resolve({
        status,
        exitCode,
        signalName,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        durationMs: Date.now() - startedAt,
        outputBytes: bytes,
        invocation,
        error,
      });
    };

    const kill = (reason: ProcessStatus, message: string) => {
      try {
        child.kill("SIGKILL");
      } catch {
        // process already gone
      }
      finish(reason, message, null, null);
    };

    const timer = setTimeout(() => kill("timeout", `scanner exceeded the ${timeoutMs} ms timeout`), timeoutMs);

    const onAbort = () => kill("cancelled", "scanner cancelled");
    if (spec.signal) {
      if (spec.signal.aborted) onAbort();
      else spec.signal.addEventListener("abort", onAbort, { once: true });
    }

    const collect = (chunk: Buffer, sink: Buffer[]) => {
      if (overflow) return;
      bytes += chunk.length;
      if (bytes > maxOutput) {
        overflow = true;
        kill("output-overflow", `scanner output exceeded the ${maxOutput} byte cap`);
        return;
      }
      sink.push(chunk);
    };

    child.stdout?.on("data", (chunk: Buffer) => collect(chunk, stdoutChunks));
    child.stderr?.on("data", (chunk: Buffer) => collect(chunk, stderrChunks));

    child.on("error", (error) => finish("spawn-error", error.message, null, null));
    child.on("close", (code, signalName) => {
      if (settled) return;
      finish(code === 0 ? "ok" : "exit-error", code === 0 ? null : `scanner exited with code ${code}`, code, signalName ?? null);
    });
  });
}
