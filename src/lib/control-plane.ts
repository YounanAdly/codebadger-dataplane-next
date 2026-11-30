// src/lib/control-plane.ts

/**
 * الإبلاغ عن نتائج الـ review runs إلى الـ Control Plane.
 *
 * المتغيرات المطلوبة (توفرها المنصة تلقائياً عند الـ provisioning):
 * - PLATFORM_URL: رابط الـ control plane
 * - PROJECT_ID: معرف المشروع
 * - WEBHOOK_SECRET: سر المشروع — يُستخدم أيضاً لمصادقة البلاغ
 *
 * الفشل في الإبلاغ لا يعطل عملية الـ review نفسها أبداً.
 */

export interface ControlPlaneRunReport {
  eventType: string;
  prNumber?: number | null;
  verdict?: string | null;
  findings?: number;
  durationMs?: number | null;
  status: "success" | "failed" | "skipped";
  errorMsg?: string | null;
}

export interface StructuredReviewReport {
  provider: "GITHUB" | "AZURE_DEVOPS" | "GITLAB";
  repositoryId: string;
  prNumber: number;
  revision: string;
  /** Review-config hash — must match the claim-time canonical identity. */
  configHash?: string | null;
  eventType: string;
  verdict: string;
  durationMs: number;
  author: { id: string; displayName: string; isBot: boolean };
  changedLines: number;
  changedFiles: number;
  prState?: string | null;
  mergedAt?: string | null;
  findings: Array<{
    severity: string; category: string; source: string; ruleId: string | null;
    title: string; file: string | null; line: number | null;
  }>;
}

export async function reportPrState(report: {
  provider: "GITHUB" | "AZURE_DEVOPS" | "GITLAB"; repositoryId: string; prNumber: number;
  state: string; mergedAt: string | null;
}): Promise<boolean> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return false;
  try {
    const response = await fetch(`${platformUrl.replace(/\/$/, "")}/api/ingest/pr-state`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-project-id": projectId, authorization: `Bearer ${secret}` },
      body: JSON.stringify(report), signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) console.error(`[control-plane] PR state report failed: ${response.status}`);
    return response.ok;
  } catch (error) {
    console.error("[control-plane] PR state report error:", error);
    return false;
  }
}

/** Best-effort structured telemetry; old control planes still receive run totals. */
export async function reportStructuredReview(report: StructuredReviewReport): Promise<boolean> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return false;
  try {
    const res = await fetch(`${platformUrl.replace(/\/$/, "")}/api/ingest/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-project-id": projectId, authorization: `Bearer ${secret}` },
      body: JSON.stringify(report),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      console.error(`[control-plane] structured report failed: ${res.status}`);
      return false;
    }
    return true;
  } catch (error) {
    console.error("[control-plane] structured report error:", error);
    return false;
  }
}

export function isControlPlaneReportingEnabled(): boolean {
  return !!(
    process.env.PLATFORM_URL &&
    process.env.PROJECT_ID &&
    process.env.WEBHOOK_SECRET
  );
}

/**
 * Check with the Control Plane whether this project is active.
 * Returns true if active, false if inactive, and true (fail-open) if the
 * check fails so we don't block reviews due to a transient network error.
 */
export async function checkProjectActive(): Promise<boolean> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;

  if (!platformUrl || !projectId || !secret) return true; // fail-open if not configured

  try {
    const res = await fetch(
      `${platformUrl.replace(/\/$/, "")}/api/ingest/runs`,
      {
        method: "GET",
        headers: {
          "x-project-id": projectId,
          authorization: `Bearer ${secret}`,
        },
        signal: AbortSignal.timeout(5000),
      }
    );

    if (res.ok) {
      const data = await res.json();
      return data.active !== false;
    }
    // If the check fails, fail-open so we don't block reviews
    return true;
  } catch {
    return true; // fail-open on network error
  }
}

export async function reportRun(report: ControlPlaneRunReport): Promise<void> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;

  if (!platformUrl || !projectId || !secret) return;

  try {
    const res = await fetch(`${platformUrl.replace(/\/$/, "")}/api/ingest/runs`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-project-id": projectId,
        authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify({
        eventType: report.eventType,
        prNumber: report.prNumber ?? null,
        verdict: report.verdict ?? null,
        findings: report.findings ?? 0,
        durationMs: report.durationMs ?? null,
        status: report.status,
        errorMsg: report.errorMsg ?? null,
      }),
      signal: AbortSignal.timeout(10000),
    });



    if (!res.ok) {
      console.error(
        `[control-plane] reportRun failed: ${res.status} ${await res.text().catch(() => "")}`
      );
    }
  } catch (error) {
    // لا نكسر مسار الـ review أبداً بسبب فشل الإبلاغ
    console.error("[control-plane] reportRun error:", error);
  }
}

// ── Fresh GitHub token from the Control Plane ──
//
// GitHub App user-to-server tokens expire (~8h). A snapshot stored in the
// GITHUB_TOKEN env var at webhook-creation time goes stale and every GitHub
// API call starts failing with 401 "Bad credentials" a day later. The
// Control Plane exposes POST /api/data-plane/credentials so a Data Plane can
// exchange PROJECT_ID + WEBHOOK_SECRET for a freshly-refreshed token.

const GITHUB_TOKEN_CACHE_TTL_MS = 10 * 60 * 1000; // tokens live ~8h; cache briefly
let cachedGithubToken: { token: string; fetchedAt: number } | null = null;
let inflightGithubToken: Promise<string | null> | null = null;

async function fetchGithubTokenFromControlPlane(): Promise<string | null> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return null;

  try {
    const res = await fetch(
      `${platformUrl.replace(/\/$/, "")}/api/data-plane/credentials`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ projectId, webhookSecret: secret }),
        signal: AbortSignal.timeout(5000),
      }
    );
    if (!res.ok) {
      // 409 github_not_connected = owner must reconnect; other statuses are
      // transient (429/5xx) — either way we fall back to the static token.
      console.error(`[control-plane] credentials request failed: ${res.status}`);
      return null;
    }
    const data = await res.json();
    return typeof data.token === "string" && data.token ? data.token : null;
  } catch (error) {
    console.error("[control-plane] credentials request error:", error);
    return null;
  }
}

/**
 * GitHub access token for reviews. Prefers a freshly-refreshed token from
 * the Control Plane; falls back to the static GITHUB_TOKEN env for old
 * setups or when the Control Plane is unreachable. Never logs the token.
 */
export async function getGithubToken(): Promise<string | null> {
  if (
    cachedGithubToken &&
    Date.now() - cachedGithubToken.fetchedAt < GITHUB_TOKEN_CACHE_TTL_MS
  ) {
    return cachedGithubToken.token;
  }
  if (inflightGithubToken) return inflightGithubToken;

  inflightGithubToken = (async () => {
    const fresh = await fetchGithubTokenFromControlPlane();
    if (fresh) {
      cachedGithubToken = { token: fresh, fetchedAt: Date.now() };
      return fresh;
    }
    return process.env.GITHUB_TOKEN || null;
  })().finally(() => {
    inflightGithubToken = null;
  });

  return inflightGithubToken;
}

// ── Fresh Azure DevOps token from the Control Plane ──
//
// Entra tokens for Azure DevOps live ~1 hour. The static AZURE_DEVOPS_PAT
// env is kept only as a legacy fallback; Azure Data Planes fetch a fresh
// Bearer token per run through the same credentials endpoint.

const AZURE_TOKEN_CACHE_TTL_MS = 10 * 60 * 1000;
let cachedAzureToken: {
  authHeader: string;
  organization: string;
  project?: string;
  repositoryName?: string;
  fetchedAt: number;
} | null = null;
let inflightAzureToken: Promise<{
  authHeader: string;
  organization: string;
  project?: string;
  repositoryName?: string;
} | null> | null = null;

function azureAuthHeaderFromEnv(): string | null {
  const pat = process.env.AZURE_DEVOPS_PAT;
  const org = process.env.AZURE_DEVOPS_ORG;
  if (!pat || !org) return null;
  return `Basic ${Buffer.from(`:${pat}`).toString("base64")}`;
}

async function fetchAzureTokenFromControlPlane(): Promise<{
  authHeader: string;
  organization: string;
  project?: string;
  repositoryName?: string;
} | null> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return null;

  try {
    const res = await fetch(
      `${platformUrl.replace(/\/$/, "")}/api/data-plane/credentials`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ projectId, webhookSecret: secret }),
        signal: AbortSignal.timeout(5000),
      }
    );
    if (!res.ok) {
      console.error(`[control-plane] azure credentials failed: ${res.status}`);
      return null;
    }
    const data = await res.json();
    if (!data.token || !data.organization) return null;
    const scheme = data.scheme === "Basic" ? "Basic" : "Bearer";
    return {
      authHeader:
        scheme === "Basic"
          ? `Basic ${Buffer.from(`:${data.token}`).toString("base64")}`
          : `Bearer ${data.token}`,
      organization: data.organization,
      project: typeof data.project === "string" ? data.project : undefined,
      repositoryName:
        typeof data.repositoryName === "string" ? data.repositoryName : undefined,
    };
  } catch (error) {
    console.error("[control-plane] azure credentials error:", error);
    return null;
  }
}

/**
 * Azure DevOps authorization header + organization for ADO API calls.
 * Prefers a fresh Entra token from the Control Plane; falls back to the
 * legacy AZURE_DEVOPS_PAT env. Returns null when neither is available.
 */
export async function getAzureDevOpsToken(): Promise<{
  authHeader: string;
  organization: string;
  project?: string;
  repositoryName?: string;
} | null> {
  const org = process.env.AZURE_DEVOPS_ORG || "";
  if (
    cachedAzureToken &&
    Date.now() - cachedAzureToken.fetchedAt < AZURE_TOKEN_CACHE_TTL_MS
  ) {
    return cachedAzureToken;
  }
  if (inflightAzureToken) return inflightAzureToken;

  inflightAzureToken = (async () => {
    const fresh = await fetchAzureTokenFromControlPlane();
    if (fresh) {
      cachedAzureToken = { ...fresh, fetchedAt: Date.now() };
      return fresh;
    }
    const header = azureAuthHeaderFromEnv();
    if (header && org) {
      return { authHeader: header, organization: org };
    }
    return null;
  })().finally(() => {
    inflightAzureToken = null;
  });

  return inflightAzureToken;
}

// ── Fresh GitLab token from the Control Plane ──
//
// GitLab OAuth access tokens always expire (~2h) and cannot be made
// non-expiring, so the static GITLAB_TOKEN env pushed at webhook-creation
// time is only a fallback. The Control Plane credentials endpoint returns a
// freshly validated/refreshed token (plus the instance base URL) per request.

const GITLAB_TOKEN_CACHE_TTL_MS = 10 * 60 * 1000;
let cachedGitLabToken: {
  token: string;
  baseUrl: string;
  fetchedAt: number;
} | null = null;
let inflightGitLabToken: Promise<{ token: string; baseUrl: string } | null> | null =
  null;

function gitlabBaseUrlFromEnv(): string {
  return (process.env.GITLAB_URL || "https://gitlab.com")
    .trim()
    .replace(/\/+$/, "");
}

async function fetchGitLabTokenFromControlPlane(): Promise<{
  token: string;
  baseUrl: string;
} | null> {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return null;

  try {
    const res = await fetch(
      `${platformUrl.replace(/\/$/, "")}/api/data-plane/credentials`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ projectId, webhookSecret: secret }),
        signal: AbortSignal.timeout(5000),
      }
    );
    if (!res.ok) {
      // 409 gitlab_not_connected = owner must reconnect; other statuses are
      // transient (429/5xx) — either way we fall back to the static token.
      console.error(`[control-plane] gitlab credentials failed: ${res.status}`);
      return null;
    }
    const data = await res.json();
    if (!data.token || typeof data.token !== "string") return null;
    return {
      token: data.token,
      baseUrl:
        typeof data.gitlabUrl === "string" && data.gitlabUrl
          ? data.gitlabUrl.replace(/\/+$/, "")
          : gitlabBaseUrlFromEnv(),
    };
  } catch (error) {
    console.error("[control-plane] gitlab credentials error:", error);
    return null;
  }
}

/**
 * GitLab access token + instance base URL for MR reviews. Prefers a
 * freshly-refreshed token from the Control Plane; falls back to the static
 * GITLAB_TOKEN env for old setups or when the Control Plane is unreachable.
 * Never logs the token.
 */
export async function getGitLabToken(): Promise<{
  token: string;
  baseUrl: string;
} | null> {
  if (
    cachedGitLabToken &&
    Date.now() - cachedGitLabToken.fetchedAt < GITLAB_TOKEN_CACHE_TTL_MS
  ) {
    return { token: cachedGitLabToken.token, baseUrl: cachedGitLabToken.baseUrl };
  }
  if (inflightGitLabToken) return inflightGitLabToken;

  inflightGitLabToken = (async () => {
    const fresh = await fetchGitLabTokenFromControlPlane();
    if (fresh) {
      cachedGitLabToken = { ...fresh, fetchedAt: Date.now() };
      return fresh;
    }
    const envToken = process.env.GITLAB_TOKEN || null;
    return envToken ? { token: envToken, baseUrl: gitlabBaseUrlFromEnv() } : null;
  })().finally(() => {
    inflightGitLabToken = null;
  });

  return inflightGitLabToken;
}

// ── Durable review-job lifecycle (V5.1) ─────────────────────────────────────
// Essential calls (claim/renew/publish intent) surface failures to the
// caller; telemetry calls are best-effort and never break a review.

export type ReviewJobProvider = "GITHUB" | "GITLAB" | "AZURE_DEVOPS";

export interface ReviewJobRegistration {
  provider: ReviewJobProvider;
  repositoryId: string;
  prNumber: number;
  provisionalRevision: string;
  eventType: string;
  traceId?: string | null;
  jobPayload?: Record<string, unknown> | null;
}

export interface ReviewJobClaim {
  claimed: boolean;
  runId?: string;
  reason?: string;
  duplicate?: boolean;
  /** V5.2: claimed a stale-running row — the previous worker died (hard kill). */
  recovered?: boolean;
  resumed?: boolean;
  leaseToken?: string;
  leaseEpoch?: number;
  leaseTtlMs?: number;
  /** claim-next: what kind of work was claimed (V6). */
  kind?: "queued" | "interrupted" | "retry" | "recovery" | "title";
  /** claim: a retry_wait run that is not due yet. */
  retryNotBefore?: string;
  run?: {
    provider: string | null;
    repositoryId: string | null;
    prNumber: number | null;
    eventType: string;
    revision: string | null;
    jobPayload: Record<string, unknown> | null;
    traceId: string | null;
  };
  /** kind === "title": a PR-title operation claimed from the queue (V6). */
  title?: TitleClaim;
  /** Set by the client when the Control Plane could not be reached or
   *  answered with an error — distinguishes an outage from an empty queue. */
  failure?: { status: number | null; reason: string };
}

export interface TitleClaim {
  titleOperationId: string;
  claimToken: string;
  resume: "generate" | "apply";
  originalTitle: string | null;
  generatedTitle: string | null;
  repositoryId: string;
  prNumber: number;
  run: {
    provider: string | null;
    repositoryId: string | null;
    prNumber: number | null;
    eventType: string;
    revision: string | null;
    jobPayload: Record<string, unknown> | null;
    traceId: string | null;
  };
}

export interface CanonicalIdentityPayload {
  revisionFingerprint: string;
  configHash: string;
  externalEventId: string;
  reviewedHeadSha?: string | null;
  reviewedBaseSha?: string | null;
  reviewedStartSha?: string | null;
  reviewedIterationId?: number | null;
}

function cpUrl(path: string): string | null {
  const platformUrl = process.env.PLATFORM_URL;
  const projectId = process.env.PROJECT_ID;
  const secret = process.env.WEBHOOK_SECRET;
  if (!platformUrl || !projectId || !secret) return null;
  return `${platformUrl.replace(/\/$/, "")}${path}`;
}

function cpHeaders(): Record<string, string> {
  return {
    "Content-Type": "application/json",
    "x-project-id": process.env.PROJECT_ID || "",
    authorization: `Bearer ${process.env.WEBHOOK_SECRET || ""}`,
  };
}

/**
 * Authenticated JSON POST to a Control Plane ingest endpoint. Resolves with
 * the HTTP status and parsed body (null when not JSON); rejects only on
 * transport failure/timeout or when the control plane is not configured.
 * Used by the durable AI-attempt and PR-title clients.
 */
export async function cpPostJson(path: string, body: unknown, timeoutMs = 10_000): Promise<{ status: number; data: any }> {
  const url = cpUrl(path);
  if (!url) throw Object.assign(new Error("control plane not configured"), { code: "cp_not_configured" });
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
    redirect: "manual",
  });
  const data = await res.json().catch(() => null);
  return { status: res.status, data };
}

export function isControlPlaneConfigured(): boolean {
  return cpUrl("/") !== null;
}

/** Durable registration — MUST succeed before the webhook acknowledges. */
export async function registerReviewJob(spec: ReviewJobRegistration): Promise<{ queued: boolean; runId: string; existed: boolean; pendingUpdate: boolean } | null> {
  const url = cpUrl("/api/ingest/review-jobs/register");
  if (!url) return null;
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(spec),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`review-jobs/register failed: ${res.status} ${(await res.text().catch(() => "")).slice(0, 300)}`);
  }
  return res.json();
}

export async function claimReviewJob(payload: {
  runId: string;
  leaseToken?: string | null;
  providerVerified: boolean;
  traceId?: string | null;
}): Promise<ReviewJobClaim> {
  const url = cpUrl("/api/ingest/review-jobs/claim");
  if (!url) throw new Error("control plane not configured");
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  const data = await res.json().catch(() => ({ claimed: false, reason: "invalid_response" }));
  if (res.status === 403 && data?.error === "project_inactive") return { claimed: false, reason: "project_inactive" };
  if (!res.ok && res.status !== 409) {
    throw Object.assign(new Error(`review-jobs/claim failed: ${res.status}`), { status: res.status });
  }
  return data as ReviewJobClaim;
}

/** Canonical identity binding under the SAME provisional lease (V5.2 §6). */
export async function bindReviewJob(payload: {
  runId: string;
  leaseToken: string;
  leaseEpoch: number;
  traceId?: string | null;
  canonical: CanonicalIdentityPayload;
}): Promise<{ bound: boolean; reason?: string; duplicate?: boolean; switched?: boolean; runId?: string; leaseToken?: string; leaseEpoch?: number; retryNotBefore?: string }> {
  const url = cpUrl("/api/ingest/review-jobs/bind");
  if (!url) throw new Error("control plane not configured");
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  const data = await res.json().catch(() => ({ bound: false, reason: "invalid_response" }));
  if (res.status === 403 && data?.error === "project_inactive") return { bound: false, reason: "project_inactive" };
  if (!res.ok && res.status !== 409) {
    throw Object.assign(new Error(`review-jobs/bind failed: ${res.status}`), { status: res.status });
  }
  return data as { bound: boolean; reason?: string; duplicate?: boolean; switched?: boolean; runId?: string; leaseToken?: string; leaseEpoch?: number; retryNotBefore?: string };
}

/**
 * CRITICAL event append (V5.2 §2A) — awaited, bounded retry, THROWS on final
 * failure so the caller stops advancing instead of faking progress. Fenced.
 * Optional/diagnostic events keep using the best-effort sink.
 */
export async function appendCriticalReviewEvent(lease: ReviewLeaseRef, event: Record<string, unknown>, idempotencyKey: string): Promise<void> {
  const url = cpUrl("/api/ingest/review-events");
  if (!url) return; // no control plane configured — non-job runs
  let lastError: unknown = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: cpHeaders(),
        body: JSON.stringify({
          runId: lease.runId,
          leaseToken: lease.leaseToken,
          leaseEpoch: lease.leaseEpoch,
          events: [{ ...event, idempotencyKey }],
        }),
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) return;
      if (res.status === 409) {
        throw Object.assign(new Error("critical_event_stale_lease"), { stale: true });
      }
      lastError = new Error(`review-events critical append failed: ${res.status}`);
    } catch (error) {
      if ((error as any)?.stale) throw error;
      lastError = error;
    }
    if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
  }
  throw Object.assign(new Error(`critical_event_persistence_lost: ${lastError instanceof Error ? lastError.message : lastError}`), {
    phase: (event as any).phase ?? "unknown",
  });
}

/**
 * Atomically claim the next unit of work (review run or PR-title operation).
 * Never throws: an unreachable/erroring Control Plane is reported through
 * `failure` so the worker endpoint can answer with a non-2xx status instead of
 * pretending the queue was empty.
 */
export async function claimNextReviewJob(): Promise<ReviewJobClaim> {
  const url = cpUrl("/api/ingest/review-jobs/claim-next");
  if (!url) return { claimed: false, reason: "not_configured", failure: { status: null, reason: "not_configured" } };
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: cpHeaders(),
      body: JSON.stringify({}),
      signal: AbortSignal.timeout(10000),
    });
  } catch (error) {
    const reason = error instanceof Error && error.name === "TimeoutError" ? "control_plane_timeout" : "control_plane_unreachable";
    return { claimed: false, reason, failure: { status: null, reason } };
  }
  const data = await res.json().catch(() => null);
  if (res.status === 403 && data?.error === "project_inactive") return { claimed: false, reason: "project_inactive" };
  if (!res.ok) return { claimed: false, reason: `http_${res.status}`, failure: { status: res.status, reason: `control_plane_http_${res.status}` } };
  return (data ?? { claimed: false, reason: "invalid_response", failure: { status: res.status, reason: "invalid_response" } }) as ReviewJobClaim;
}

export async function renewLease(lease: { runId: string; leaseToken: string; leaseEpoch: number }): Promise<{ owned: boolean; reason?: string; leaseTtlMs?: number }> {
  const url = cpUrl("/api/ingest/review-jobs/renew");
  if (!url) return { owned: true, reason: "not_configured" };
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(lease),
    signal: AbortSignal.timeout(8000),
  });
  const data = await res.json().catch(() => ({ owned: false, reason: "invalid_response" }));
  return data as { owned: boolean; reason?: string; leaseTtlMs?: number };
}

export async function supersedeRun(lease: { runId: string; leaseToken: string; leaseEpoch: number }, reason: string): Promise<boolean> {
  const url = cpUrl("/api/ingest/review-jobs/supersede");
  if (!url) return false;
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify({ ...lease, reason }),
    signal: AbortSignal.timeout(8000),
  });
  return res.ok;
}

export interface PublishIntentResult {
  granted: boolean;
  reason?: string;
  holderRunId?: string;
  reconcileRequired?: boolean;
  stolenFrom?: string;
}

export async function acquirePublishIntent(lease: { runId: string; leaseToken: string; leaseEpoch: number }): Promise<PublishIntentResult> {
  const url = cpUrl("/api/ingest/review-jobs/publish-intent");
  if (!url) return { granted: true, reason: "not_configured" };
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(lease),
    signal: AbortSignal.timeout(10000),
  });
  const data = await res.json().catch(() => ({ granted: false, reason: "invalid_response" }));
  return data as PublishIntentResult;
}

/** Owner lease or successor (live lease on the same PR) resolving a dead run. */
export async function confirmPublish(
  target: { runId: string },
  auth: { leaseToken: string; leaseEpoch: number } | { successor: { runId: string; leaseToken: string; leaseEpoch: number } },
  publishRef?: Record<string, unknown> | null
): Promise<boolean> {
  const url = cpUrl("/api/ingest/review-jobs/publish-confirm");
  if (!url) return true;
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify({ runId: target.runId, ...auth, ...(publishRef ? { publishRef } : {}) }),
    signal: AbortSignal.timeout(8000),
  });
  return res.ok;
}

export async function resetPublish(
  target: { runId: string },
  auth: { leaseToken: string; leaseEpoch: number } | { successor: { runId: string; leaseToken: string; leaseEpoch: number } },
  proof: string
): Promise<boolean> {
  const url = cpUrl("/api/ingest/review-jobs/publish-reset");
  if (!url) return true;
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify({ runId: target.runId, ...auth, proof }),
    signal: AbortSignal.timeout(8000),
  });
  return res.ok;
}

export async function finalizeReviewRun(report: {
  runId: string;
  leaseToken: string;
  leaseEpoch: number;
  status: "success" | "failed" | "interrupted" | "superseded" | "retry_wait";
  failureClass?: "transient" | "permanent" | null;
  /** retry_wait only — earliest time the next AI attempt may run (ISO-8601). */
  retryNotBefore?: string | null;
  verdict?: string | null;
  findings?: number | null;
  durationMs?: number | null;
  errorMsg?: string | null;
  failedPhase?: string | null;
  batchesTotal?: number | null;
  batchesCompleted?: number | null;
  publishedAt?: string | null;
}): Promise<{ finalized: boolean; followUpRunId?: string | null } | null> {
  const url = cpUrl("/api/ingest/review-jobs/finalize");
  if (!url) return null;
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(report),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) {
    console.error(`[control-plane] finalize failed: ${res.status}`);
    return null;
  }
  return res.json();
}

// ── Checkpoint store clients ──

export interface CheckpointWrite {
  checkpointType: "batch" | "integration";
  batchIndex: number;
  batchCount: number;
  payload: Record<string, unknown>;
  provider?: string | null;
  model?: string | null;
  usage?: Record<string, unknown> | null;
}

export async function saveReviewCheckpoints(payload: {
  runId: string;
  leaseToken: string;
  leaseEpoch: number;
  revisionFingerprint: string;
  configHash: string;
  checkpoints: CheckpointWrite[];
  /** Critical events committed in the SAME transaction as the checkpoints
   *  (e.g. batch_completed) — atomic by construction (V5.2 §5). */
  events?: Array<Record<string, unknown>>;
  /** AI attempts whose results are in this write — marked `checkpointed`
   *  atomically so their saved responses are never re-used or re-billed. */
  attemptCheckpointed?: string[];
  plan?: { groups: unknown; batchFileIds: unknown; source: string; provider?: string | null; model?: string | null } | null;
}): Promise<{ ok: boolean; stale?: boolean }> {
  const url = cpUrl("/api/ingest/review-checkpoints");
  if (!url) return { ok: true };
  const res = await fetch(url, {
    method: "POST",
    headers: cpHeaders(),
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  if (res.status === 409) return { ok: false, stale: true };
  return { ok: res.ok };
}

export async function loadReviewCheckpoints(query: {
  repositoryId: string;
  prNumber: number;
  revisionFingerprint: string;
  configHash: string;
}): Promise<{
  batches: Array<{ checkpointType: "batch" | "integration"; batchIndex: number; batchCount: number; payload: Record<string, unknown>; provider?: string | null; model?: string | null; usage?: Record<string, unknown> | null }>;
  plan: { groups: unknown; batchFileIds: unknown; source: string } | null;
} | null> {
  const url = cpUrl("/api/ingest/review-checkpoints");
  if (!url) return null;
  const qs = new URLSearchParams({
    repositoryId: query.repositoryId,
    prNumber: String(query.prNumber),
    revisionFingerprint: query.revisionFingerprint,
    configHash: query.configHash,
  });
  const res = await fetch(`${url}?${qs}`, {
    headers: cpHeaders(),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) return null;
  return res.json();
}

// ── Telemetry sink (best-effort buffered events) ──

export interface ReviewLeaseRef {
  runId: string;
  leaseToken: string;
  leaseEpoch: number;
}

import type { ReviewEvent } from "./reviewer-core/review-checkpoints.ts";

/**
 * Buffered event sink — batches minor events and flushes at natural
 * boundaries (attempts, batches, phases). Failures are swallowed and
 * counted; they never affect the review or lease ownership.
 */
export function createReviewTelemetrySink(getLease: () => ReviewLeaseRef | null) {
  const buffer: ReviewEvent[] = [];
  let dropped = 0;
  let progress: { batchesCompleted?: number; batchesTotal?: number } = {};

  async function flush(): Promise<void> {
    const lease = getLease();
    const events = buffer.splice(0, buffer.length);
    if (!lease || (events.length === 0 && Object.keys(progress).length === 0)) return;
    try {
      const url = cpUrl("/api/ingest/review-events");
      if (!url) return;
      const res = await fetch(url, {
        method: "POST",
        headers: cpHeaders(),
        body: JSON.stringify({
          runId: lease.runId,
          leaseToken: lease.leaseToken,
          leaseEpoch: lease.leaseEpoch,
          events,
          batchesCompleted: progress.batchesCompleted ?? null,
          batchesTotal: progress.batchesTotal ?? null,
        }),
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) dropped += events.length;
    } catch {
      dropped += events.length;
    }
  }

  return {
    event(event: ReviewEvent): void {
      buffer.push(event);
      if (buffer.length >= 20) void flush();
    },
    setProgress(batchesCompleted: number, batchesTotal: number): void {
      progress = { batchesCompleted, batchesTotal };
    },
    /** Flush at natural boundaries — also acts as an application-level heartbeat. */
    flush(): Promise<void> {
      return flush();
    },
    droppedCount(): number {
      return dropped;
    },
  };
}

/** Independent alert channel (works even when the control plane is down). */
export async function sendReviewAlert(message: string, detail: Record<string, unknown>): Promise<void> {
  const url = process.env.ALERT_WEBHOOK_URL;
  if (!url) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: `[Codrevia] ${message}`, ...detail }),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // Alerts are best-effort by definition.
  }
}

// ── PR title operation (V6): generated and applied at most once per PR ─────

export type TitleBeginResult =
  | {
      proceed: true;
      titleOperationId: string;
      claimToken: string;
      resume: "generate" | "apply";
      generatedTitle: string | null;
      originalTitle: string | null;
    }
  | { proceed: false; reason: string; state?: string; nextRetryAt?: string | null };

/** Ask the Control Plane for the right to generate/apply the PR title. The
 *  run must already be `success`. Returns proceed:false when the title was
 *  already handled (applied/skipped/failed) — the title is never regenerated. */
export async function beginTitleOperation(input: {
  runId: string;
  provider: ReviewJobProvider;
  repositoryId: string;
  prNumber: number;
  currentTitle?: string | null;
}): Promise<TitleBeginResult> {
  const { status, data } = await cpPostJson("/api/ingest/pr-title/begin", input, 10_000);
  if (status !== 200 || !data || typeof data.proceed !== "boolean") {
    throw new Error(`pr-title/begin failed: ${status}`);
  }
  return data as TitleBeginResult;
}

/** Persist the generated title BEFORE the provider PATCH so an apply failure
 *  never triggers a second AI generation. */
export async function recordGeneratedTitle(input: {
  titleOperationId: string;
  claimToken: string;
  title: string;
  attemptId?: string | null;
}): Promise<boolean> {
  const { status } = await cpPostJson("/api/ingest/pr-title/generated", input, 10_000);
  return status === 200;
}

export async function recordTitleOutcome(input: {
  titleOperationId: string;
  claimToken: string;
  outcome: "applied" | "skipped_user_modified" | "skipped_unchanged" | "apply_failed";
  error?: string | null;
  retryable?: boolean;
}): Promise<{ recorded: boolean; state?: string; nextRetryAt?: string | null }> {
  const { status, data } = await cpPostJson("/api/ingest/pr-title/outcome", input, 10_000);
  return status === 200 ? { recorded: true, state: data?.state, nextRetryAt: data?.nextRetryAt ?? null } : { recorded: false };
}
