import { neon } from "@neondatabase/serverless";
import { randomUUID, createHash } from "node:crypto";

export interface RpmStore {
  tryReserve(reservationId: string, provider: string, scope: string, model: string, rpm: number, instanceId: string, requestHash: string): Promise<{ ok: boolean; existing: boolean }>;
}

let configuredRpm = 0;
let configuredProvider = "gemini";
let configuredModel = "default";
let configuredProject = "default";
let configuredScope = "";
let store: RpmStore | null = null;
const instanceId = `${process.pid}-${Math.random().toString(36).slice(2)}`;

function scopeFor(provider: string, project: string, model: string): string {
  return `${provider}:${project}:${model}`;
}

class InMemoryRpmStore implements RpmStore {
  private rows = new Map<string, { scope: string; requestHash: string; slotTime: number }>();
  async tryReserve(reservationId: string, _provider: string, scope: string, _model: string, rpm: number, _instanceId: string, requestHash: string): Promise<{ ok: boolean; existing: boolean }> {
    const now = Date.now();
    const cutoff = now - 60_000;
    const existing = this.rows.get(reservationId);
    if (existing) {
      if (existing.scope !== scope || existing.requestHash !== requestHash) return { ok: false, existing: true };
      if (existing.slotTime <= cutoff) return { ok: false, existing: true };
      return { ok: true, existing: true };
    }
    let count = 0;
    for (const r of this.rows.values()) {
      if (r.scope === scope && r.slotTime > cutoff) count++;
    }
    if (count >= rpm) return { ok: false, existing: false };
    this.rows.set(reservationId, { scope, requestHash, slotTime: now });
    return { ok: true, existing: false };
  }
}

class NeonRpmStore implements RpmStore {
  private sql: any;
  constructor(databaseUrl: string) {
    this.sql = neon(databaseUrl);
  }
  async tryReserve(reservationId: string, provider: string, scope: string, model: string, rpm: number, instanceId: string, requestHash: string): Promise<{ ok: boolean; existing: boolean }> {
    const rows = await this.sql`SELECT reservation_id, was_existing, accepted FROM reserve_gemini_rpm_slot(${reservationId}::uuid, ${provider}, ${scope}, ${model}, ${rpm}, ${instanceId}, ${requestHash})`;
    const r = Array.isArray(rows) ? rows[0] : null;
    if (!r) return { ok: false, existing: false };
    return { ok: !!r.accepted, existing: !!r.was_existing };
  }
}

export function configureRpm(rpm: number, provider = "gemini", model = "default", project = process.env.GEMINI_PROJECT_ID || process.env.GOOGLE_CLOUD_PROJECT): void {
  if (!Number.isFinite(rpm) || rpm <= 0) {
    configuredRpm = 0;
    return;
  }
  const resolvedProject = project || (process.env.NODE_ENV === "production" || process.env.VERCEL ? null : "default-project");
  if (!resolvedProject) {
    throw new Error("GEMINI_PROJECT_ID is required for RPM quota scope in production");
  }
  configuredRpm = Math.floor(rpm);
  configuredProvider = provider;
  configuredModel = model;
  configuredProject = resolvedProject;
  configuredScope = scopeFor(provider, resolvedProject, model);
  if (!store) {
    const url = process.env.DATABASE_URL || process.env.NEON_DATABASE_URL;
    if (url) store = new NeonRpmStore(url);
    else store = new InMemoryRpmStore();
  }
}

export function setRpmStore(s: RpmStore): void { store = s; }
export function getRpmStore(): RpmStore | null { return store; }

export async function acquireRpmSlot(requestHash = ""): Promise<string> {
  if (configuredRpm <= 0) return "";
  if (!store) {
    const url = process.env.DATABASE_URL || process.env.NEON_DATABASE_URL;
    if (url) store = new NeonRpmStore(url);
    else store = new InMemoryRpmStore();
  }
  const rid = randomUUID();
  const rh = requestHash || createHash("sha256").update(`${Date.now()}-${Math.random()}`).digest("hex");
  const scope = configuredScope;
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    let res: { ok: boolean; existing: boolean };
    try {
      res = await store.tryReserve(rid, configuredProvider, scope, configuredModel, configuredRpm, instanceId, rh);
    } catch (err) {
      throw new Error("RPM store unavailable; fail-closed: " + (err instanceof Error ? err.message : String(err)));
    }
    if (res.ok) return rid;
    await new Promise((r) => setTimeout(r, 50 + Math.floor(Math.random() * 100)));
  }
  throw new Error("Gemini RPM limit reached; could not acquire slot");
}

export function validateRpm(rpm: unknown): number {
  const n = Number(rpm);
  if (!Number.isFinite(n) || n <= 0) throw new Error("invalid RPM");
  return Math.floor(n);
}
