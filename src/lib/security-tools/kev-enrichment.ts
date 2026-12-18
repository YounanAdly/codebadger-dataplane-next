// src/lib/security-tools/kev-enrichment.ts
/**
 * CISA Known Exploited Vulnerabilities (KEV) catalog enrichment.
 *
 * Enrichment is metadata-only and conservative:
 * - a finding is linked only when its own `cve` list contains a catalog CVE;
 * - the CVE, severity, confidence and validation of the finding are unchanged;
 * - being listed in KEV is recorded as catalog membership and NEVER as proof
 *   that this finding is exploitable in the scanned application;
 * - the catalog is cached locally, never bundled, and only downloaded by an
 *   explicit `updateKevCatalog` call (refused when offline).
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { FindingKevStatus, NormalizedFinding } from "./types.ts";

export const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const KEV_CATALOG_SOURCE = "CISA KEV";
export const KEV_METADATA_SCHEMA = "codrevia.kev-retrieval.v1";
export const KEV_MAX_AGE_DAYS = 30;
const MAX_CATALOG_BYTES = 20 * 1024 * 1024;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export interface KevEntry {
  cveID: string;
  vendorProject: string | null;
  product: string | null;
  dateAdded: string | null;
  knownRansomwareCampaignUse: string | null;
}

export interface KevCatalog {
  source: "CISA KEV";
  catalogVersion: string;
  dateReleased: string | null;
  sha256: string;
  entries: KevEntry[];
}

export interface KevRetrievalMetadata {
  schema: typeof KEV_METADATA_SCHEMA;
  sourceUrl: string;
  cachePath: string;
  lastAttemptAt: string | null;
  lastAttemptStatus: "success" | "not-modified" | "failed" | null;
  lastAttemptError: string | null;
  lastSuccessAt: string | null;
  lastSuccessUrl: string | null;
  catalogVersion: string | null;
  dateReleased: string | null;
  entries: number | null;
  sha256: string | null;
  cacheSha256: string | null;
  etag: string | null;
  lastModified: string | null;
}

function clip(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, max) : null;
}

/**
 * Validate and parse a KEV JSON payload. Untrusted fields are clipped and
 * unknown/extra keys (descriptions, required actions, notes) are dropped.
 */
export function parseKevCatalog(raw: unknown): KevCatalog | null {
  if (!raw || typeof raw !== "object") return null;
  const value = raw as Record<string, unknown>;
  if (!Array.isArray(value.vulnerabilities)) return null;
  const entries: KevEntry[] = [];
  const seen = new Set<string>();
  for (const item of value.vulnerabilities) {
    if (!item || typeof item !== "object") continue;
    const record = item as Record<string, unknown>;
    const cveID = clip(record.cveID, 32)?.toUpperCase() ?? null;
    if (!cveID || !CVE_RE.test(cveID) || seen.has(cveID)) continue;
    seen.add(cveID);
    entries.push({
      cveID,
      vendorProject: clip(record.vendorProject, 200),
      product: clip(record.product, 200),
      dateAdded: clip(record.dateAdded, 20),
      knownRansomwareCampaignUse: clip(record.knownRansomwareCampaignUse, 40),
    });
  }
  const serialized = JSON.stringify({
    catalogVersion: clip(value.catalogVersion, 60) ?? "unknown",
    dateReleased: clip(value.dateReleased, 20),
    vulnerabilities: entries,
  });
  return {
    source: "CISA KEV",
    catalogVersion: clip(value.catalogVersion, 60) ?? "unknown",
    dateReleased: clip(value.dateReleased, 20),
    sha256: createHash("sha256").update(serialized).digest("hex"),
    entries,
  };
}

export function defaultKevCachePath(rootDir?: string): string {
  return process.env.CODREVIA_KEV_CACHE
    ? resolve(process.env.CODREVIA_KEV_CACHE)
    : join(resolve(rootDir ?? process.cwd()), ".codrevia-tools", "cache", "kev", "known_exploited_vulnerabilities.json");
}

export function kevMetadataPath(cachePath: string): string {
  return `${resolve(cachePath)}.meta.json`;
}

export function readKevCatalog(path: string): KevCatalog | null {
  try {
    if (!existsSync(path)) return null;
    if (statSync(path).size > MAX_CATALOG_BYTES) return null;
    return parseKevCatalog(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return null;
  }
}

function readKevMetadata(path: string): KevRetrievalMetadata | null {
  try {
    if (!existsSync(path)) return null;
    const raw = JSON.parse(readFileSync(path, "utf8"));
    if (!raw || typeof raw !== "object" || raw.schema !== KEV_METADATA_SCHEMA) return null;
    return {
      schema: KEV_METADATA_SCHEMA,
      sourceUrl: clip(raw.sourceUrl, 500) ?? "",
      cachePath: clip(raw.cachePath, 1000) ?? "",
      lastAttemptAt: clip(raw.lastAttemptAt, 40),
      lastAttemptStatus: ["success", "not-modified", "failed"].includes(raw.lastAttemptStatus) ? raw.lastAttemptStatus : null,
      lastAttemptError: clip(raw.lastAttemptError, 500),
      lastSuccessAt: clip(raw.lastSuccessAt, 40),
      lastSuccessUrl: clip(raw.lastSuccessUrl, 500),
      catalogVersion: clip(raw.catalogVersion, 60),
      dateReleased: clip(raw.dateReleased, 20),
      entries: Number.isFinite(raw.entries) ? Number(raw.entries) : null,
      sha256: clip(raw.sha256, 64),
      cacheSha256: clip(raw.cacheSha256, 64),
      etag: clip(raw.etag, 300),
      lastModified: clip(raw.lastModified, 100),
    };
  } catch {
    return null;
  }
}

function atomicWrite(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(temp, content, "utf8");
  renameSync(temp, path);
}

function writeKevMetadata(metadataPath: string, metadata: KevRetrievalMetadata): void {
  atomicWrite(metadataPath, `${JSON.stringify(metadata, null, 2)}\n`);
}

function baseMetadata(
  cachePath: string,
  sourceUrl: string,
  previous: KevRetrievalMetadata | null,
  at: string,
): KevRetrievalMetadata {
  return {
    schema: KEV_METADATA_SCHEMA,
    sourceUrl,
    cachePath,
    lastAttemptAt: at,
    lastAttemptStatus: previous?.lastAttemptStatus ?? null,
    lastAttemptError: previous?.lastAttemptError ?? null,
    lastSuccessAt: previous?.lastSuccessAt ?? null,
    lastSuccessUrl: previous?.lastSuccessUrl ?? null,
    catalogVersion: previous?.catalogVersion ?? null,
    dateReleased: previous?.dateReleased ?? null,
    entries: previous?.entries ?? null,
    sha256: previous?.sha256 ?? null,
    cacheSha256: previous?.cacheSha256 ?? null,
    etag: previous?.etag ?? null,
    lastModified: previous?.lastModified ?? null,
  };
}

function recordFailedAttempt(
  metadataPath: string,
  cachePath: string,
  sourceUrl: string,
  previous: KevRetrievalMetadata | null,
  at: string,
  error: string,
): void {
  try {
    const next = baseMetadata(cachePath, sourceUrl, previous, at);
    next.lastAttemptStatus = "failed";
    next.lastAttemptError = error.slice(0, 500);
    writeKevMetadata(metadataPath, next);
  } catch {
    // Metadata recording is best-effort on failure paths; the valid cache is untouched.
  }
}

export interface KevCacheStatus {
  schema: "codrevia.kev-status.v1";
  cachePath: string;
  metadataPath: string;
  status: "missing" | "invalid" | "valid" | "stale";
  valid: boolean;
  stale: boolean;
  cacheBytes: number | null;
  cacheSha256: string | null;
  catalogVersion: string | null;
  dateReleased: string | null;
  entries: number | null;
  maxAgeDays: number;
  metadata: KevRetrievalMetadata | null;
}

/** Read-only local cache status. Never performs network access or writes. */
export function readKevStatus(
  cachePath: string,
  options: { now?: Date | number; maxAgeDays?: number } = {},
): KevCacheStatus {
  const resolved = resolve(cachePath);
  const metadataPath = kevMetadataPath(resolved);
  const metadata = readKevMetadata(metadataPath);
  const maxAgeDays = options.maxAgeDays ?? KEV_MAX_AGE_DAYS;
  const nowMs = options.now instanceof Date ? options.now.getTime() : typeof options.now === "number" ? options.now : Date.now();
  if (!existsSync(resolved)) {
    return {
      schema: "codrevia.kev-status.v1",
      cachePath: resolved,
      metadataPath,
      status: "missing",
      valid: false,
      stale: false,
      cacheBytes: null,
      cacheSha256: null,
      catalogVersion: null,
      dateReleased: null,
      entries: null,
      maxAgeDays,
      metadata,
    };
  }
  let cacheBytes: number | null = null;
  let cacheSha256: string | null = null;
  try {
    const bytes = readFileSync(resolved);
    cacheBytes = bytes.byteLength;
    cacheSha256 = createHash("sha256").update(bytes).digest("hex");
  } catch {
    cacheBytes = null;
  }
  const catalog = readKevCatalog(resolved);
  if (!catalog) {
    return {
      schema: "codrevia.kev-status.v1",
      cachePath: resolved,
      metadataPath,
      status: "invalid",
      valid: false,
      stale: false,
      cacheBytes,
      cacheSha256,
      catalogVersion: null,
      dateReleased: null,
      entries: null,
      maxAgeDays,
      metadata,
    };
  }
  const reference = catalog.dateReleased ?? metadata?.lastSuccessAt ?? null;
  let stale = false;
  if (reference) {
    const parsed = Date.parse(reference);
    if (Number.isFinite(parsed)) stale = nowMs - parsed > maxAgeDays * 24 * 60 * 60 * 1000;
  }
  return {
    schema: "codrevia.kev-status.v1",
    cachePath: resolved,
    metadataPath,
    status: stale ? "stale" : "valid",
    valid: true,
    stale,
    cacheBytes,
    cacheSha256,
    catalogVersion: catalog.catalogVersion,
    dateReleased: catalog.dateReleased,
    entries: catalog.entries.length,
    maxAgeDays,
    metadata,
  };
}

export interface KevUpdateOptions {
  cachePath?: string;
  url?: string;
  offline?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  /** Clock override for deterministic tests. */
  now?: () => Date;
}

export interface KevUpdateResult {
  ok: boolean;
  cachePath: string;
  metadataPath: string;
  sourceUrl: string;
  catalogVersion: string | null;
  dateReleased: string | null;
  entries: number;
  sha256: string | null;
  cacheSha256: string | null;
  updated: boolean;
  notModified: boolean;
  retrievedAt: string | null;
  offline: boolean;
  error: string | null;
}

/** Explicit, operator-invoked catalog refresh. Never called by a scan. */
export async function updateKevCatalog(options: KevUpdateOptions = {}): Promise<KevUpdateResult> {
  const cachePath = resolve(options.cachePath ?? defaultKevCachePath());
  const metadataPath = kevMetadataPath(cachePath);
  const sourceUrl = options.url ?? CISA_KEV_URL;
  const offline = options.offline ?? false;
  const now = options.now?.() ?? new Date();
  const at = now.toISOString();
  const previous = readKevMetadata(metadataPath);
  const existingCatalog = readKevCatalog(cachePath);
  const failed = (error: string, extra: Partial<KevUpdateResult> = {}): KevUpdateResult => ({
    ok: false,
    cachePath,
    metadataPath,
    sourceUrl,
    catalogVersion: null,
    dateReleased: null,
    entries: 0,
    sha256: null,
    cacheSha256: null,
    updated: false,
    notModified: false,
    retrievedAt: null,
    offline,
    error,
    ...extra,
  });

  if (offline) {
    return failed("offline mode refuses KEV catalog download");
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(sourceUrl);
  } catch {
    return failed("invalid KEV catalog URL");
  }
  if (parsedUrl.protocol !== "https:" || !(parsedUrl.hostname === "www.cisa.gov" || parsedUrl.hostname === "cisa.gov")) {
    return failed("KEV catalog URL must be the official https://www.cisa.gov source");
  }

  const headers: Record<string, string> = { accept: "application/json" };
  if (existingCatalog && previous) {
    if (previous.etag) headers["if-none-match"] = previous.etag;
    if (previous.lastModified) headers["if-modified-since"] = previous.lastModified;
  }
  const fetchImpl = options.fetchImpl ?? fetch;
  try {
    const response = await fetchImpl(sourceUrl, {
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
      headers,
    });
    if (response.status === 304) {
      if (!existingCatalog) {
        const message = "KEV server returned 304 but no valid local cache exists";
        recordFailedAttempt(metadataPath, cachePath, sourceUrl, previous, at, message);
        return failed(message);
      }
      const existingSha = (() => {
        try {
          return createHash("sha256").update(readFileSync(cachePath)).digest("hex");
        } catch {
          return null;
        }
      })();
      const successMetadata: KevRetrievalMetadata = {
        ...baseMetadata(cachePath, sourceUrl, previous, at),
        lastAttemptStatus: "not-modified",
        lastAttemptError: null,
        lastSuccessAt: previous?.lastSuccessAt ?? at,
        lastSuccessUrl: previous?.lastSuccessUrl ?? sourceUrl,
        catalogVersion: existingCatalog.catalogVersion,
        dateReleased: existingCatalog.dateReleased,
        entries: existingCatalog.entries.length,
        sha256: existingCatalog.sha256,
        cacheSha256: existingSha,
        etag: response.headers?.get?.("etag") ?? previous?.etag ?? null,
        lastModified: response.headers?.get?.("last-modified") ?? previous?.lastModified ?? null,
      };
      writeKevMetadata(metadataPath, successMetadata);
      return {
        ok: true,
        cachePath,
        metadataPath,
        sourceUrl,
        catalogVersion: existingCatalog.catalogVersion,
        dateReleased: existingCatalog.dateReleased,
        entries: existingCatalog.entries.length,
        sha256: existingCatalog.sha256,
        cacheSha256: existingSha,
        updated: false,
        notModified: true,
        retrievedAt: successMetadata.lastSuccessAt,
        offline: false,
        error: null,
      };
    }
    if (!response.ok) {
      const message = `KEV download failed: HTTP ${response.status}`;
      recordFailedAttempt(metadataPath, cachePath, sourceUrl, previous, at, message);
      return failed(message);
    }
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > MAX_CATALOG_BYTES) {
      const message = "KEV catalog exceeds the local size cap";
      recordFailedAttempt(metadataPath, cachePath, sourceUrl, previous, at, message);
      return failed(message);
    }
    const catalog = parseKevCatalog(JSON.parse(text));
    if (!catalog) {
      const message = "KEV catalog payload failed validation";
      recordFailedAttempt(metadataPath, cachePath, sourceUrl, previous, at, message);
      return failed(message);
    }
    // Persist only the normalized safe subset, not extra upstream prose.
    const normalized = `${JSON.stringify({
      catalogVersion: catalog.catalogVersion,
      dateReleased: catalog.dateReleased,
      vulnerabilities: catalog.entries.map((entry) => ({
        cveID: entry.cveID,
        vendorProject: entry.vendorProject,
        product: entry.product,
        dateAdded: entry.dateAdded,
        knownRansomwareCampaignUse: entry.knownRansomwareCampaignUse,
      })),
    }, null, 2)}\n`;
    const cacheSha256 = createHash("sha256").update(normalized).digest("hex");
    atomicWrite(cachePath, normalized);
    const successMetadata: KevRetrievalMetadata = {
      ...baseMetadata(cachePath, sourceUrl, previous, at),
      lastAttemptStatus: "success",
      lastAttemptError: null,
      lastSuccessAt: at,
      lastSuccessUrl: sourceUrl,
      catalogVersion: catalog.catalogVersion,
      dateReleased: catalog.dateReleased,
      entries: catalog.entries.length,
      sha256: catalog.sha256,
      cacheSha256,
      etag: response.headers?.get?.("etag") ?? null,
      lastModified: response.headers?.get?.("last-modified") ?? null,
    };
    writeKevMetadata(metadataPath, successMetadata);
    return {
      ok: true,
      cachePath,
      metadataPath,
      sourceUrl,
      catalogVersion: catalog.catalogVersion,
      dateReleased: catalog.dateReleased,
      entries: catalog.entries.length,
      sha256: catalog.sha256,
      cacheSha256,
      updated: true,
      notModified: false,
      retrievedAt: at,
      offline: false,
      error: null,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    recordFailedAttempt(metadataPath, cachePath, sourceUrl, previous, at, message);
    return failed(message);
  }
}

export interface KevEnrichmentResult {
  findings: NormalizedFinding[];
  enrichedCount: number;
  catalogVersion: string | null;
}

/**
 * Attach KEV membership metadata to findings that already carry a listed CVE.
 * Severity, confidence, validation and CVE ids are never modified.
 */
export function enrichFindingsWithKev(
  findings: NormalizedFinding[],
  catalog: KevCatalog | null,
): KevEnrichmentResult {
  if (!catalog) return { findings: findings.map((finding) => ({ ...finding })), enrichedCount: 0, catalogVersion: null };
  const byCve = new Map(catalog.entries.map((entry) => [entry.cveID, entry]));
  let enrichedCount = 0;
  const out = findings.map((finding) => {
    const listed = (finding.cve ?? []).map((cve) => cve.toUpperCase()).map((cve) => byCve.get(cve)).filter((entry): entry is KevEntry => Boolean(entry));
    if (listed.length === 0) return { ...finding, kev: finding.kev ?? null };
    // If multiple CVEs are listed, keep the earliest-added one deterministically.
    const entry = [...listed].sort((a, b) => `${a.dateAdded ?? ""}\u0000${a.cveID}`.localeCompare(`${b.dateAdded ?? ""}\u0000${b.cveID}`))[0];
    const kev: FindingKevStatus = {
      listed: true,
      source: KEV_CATALOG_SOURCE,
      catalogVersion: catalog.catalogVersion,
      dateAdded: entry.dateAdded,
      vendorProject: entry.vendorProject,
      product: entry.product,
      knownRansomwareCampaignUse: entry.knownRansomwareCampaignUse,
    };
    enrichedCount += 1;
    return { ...finding, kev };
  });
  return { findings: out, enrichedCount, catalogVersion: catalog.catalogVersion };
}
