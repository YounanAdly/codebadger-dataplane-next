// Deterministic readiness model for DAST/runtime testing. This module never
// executes a scan, sends traffic, or contacts a target. It only evaluates
// whether a future runtime phase is allowed to proceed.

export const DAST_READINESS_SCHEMA = "codrevia.dast-readiness.v1";

export type DastMode = "disabled" | "passive-baseline" | "active";

export interface DastTargetConsent {
  target: string;
  writtenAuthorization: boolean;
  allowlistApproved: boolean;
  scheduledWindow?: string | null;
}

export interface DastReadinessInput {
  offline: boolean;
  mode: DastMode;
  targets: DastTargetConsent[];
  operatorConsent: boolean;
  hasSessionConfig: boolean;
  hasTargetInventory: boolean;
}

export interface DastReadinessCheck {
  id: string;
  passed: boolean;
  detail: string;
}

export interface DastReadinessResult {
  schema: string;
  allowed: boolean;
  mode: DastMode;
  checks: DastReadinessCheck[];
  blockers: string[];
  requiredConsents: string[];
  recommendedEngines: string[];
  safetyNotes: string[];
}

const RECOMMENDED_PASSIVE_ENGINES = ["owasp-zap-baseline", "testssl", "nuclei-passive-templates"];
const RECOMMENDED_ACTIVE_ENGINES = ["owasp-zap-active", "nuclei-curated-active"];

export function assessDastReadiness(input: DastReadinessInput): DastReadinessResult {
  const checks: DastReadinessCheck[] = [];
  const blockers: string[] = [];
  const requiredConsents: string[] = [];

  const offlineBlocksNetwork = input.offline;
  checks.push({
    id: "offline-policy",
    passed: !offlineBlocksNetwork || input.mode === "disabled",
    detail: input.offline
      ? "Offline mode forbids all network access; DAST cannot run."
      : "Network access is permitted by the selected profile.",
  });
  if (input.offline && input.mode !== "disabled") blockers.push("offline mode forbids network access");

  const modeValid = input.mode === "disabled" || input.mode === "passive-baseline" || input.mode === "active";
  checks.push({ id: "mode", passed: modeValid, detail: `Requested mode: ${input.mode}` });

  const targets = input.targets ?? [];
  const hasTargets = targets.length > 0;
  checks.push({
    id: "target-inventory",
    passed: input.hasTargetInventory && hasTargets,
    detail: hasTargets ? `${targets.length} target(s) supplied.` : "No DAST targets supplied.",
  });
  if (!hasTargets) blockers.push("at least one explicit target is required");

  const allowlisted = targets.length > 0 && targets.every((target) => target.allowlistApproved);
  checks.push({
    id: "target-allowlist",
    passed: input.mode === "disabled" || allowlisted,
    detail: allowlisted ? "All targets are allowlisted." : "One or more targets are not allowlisted.",
  });
  if (input.mode !== "disabled" && !allowlisted) blockers.push("all targets must be allowlisted");

  const authorized = targets.length > 0 && targets.every((target) => target.writtenAuthorization);
  checks.push({
    id: "written-authorization",
    passed: input.mode !== "active" || authorized,
    detail: authorized ? "Written authorization recorded for all targets." : "Written authorization is missing for one or more targets.",
  });
  if (input.mode === "active" && !authorized) {
    blockers.push("written authorization is required for active DAST");
    requiredConsents.push("written-authorization");
  }

  checks.push({
    id: "operator-consent",
    passed: input.mode === "disabled" || input.operatorConsent,
    detail: input.operatorConsent ? "Operator consent recorded." : "Operator consent is missing.",
  });
  if (input.mode !== "disabled" && !input.operatorConsent) {
    blockers.push("operator consent is required");
    requiredConsents.push("operator-consent");
  }

  checks.push({
    id: "session-config",
    passed: input.mode === "disabled" || input.hasSessionConfig,
    detail: input.hasSessionConfig ? "Session/auth configuration is available." : "Session/auth configuration is missing.",
  });
  if (input.mode !== "disabled" && !input.hasSessionConfig) {
    blockers.push("session and authentication configuration is required");
    requiredConsents.push("session-config");
  }

  const scheduled = targets.every((target) => !target.scheduledWindow || typeof target.scheduledWindow === "string");
  checks.push({
    id: "schedule-window",
    passed: scheduled,
    detail: scheduled ? "Schedule windows are valid." : "One or more schedule windows are invalid.",
  });

  const allowed = blockers.length === 0 && input.mode !== "disabled" ? true : input.mode === "disabled";
  // Active mode additionally requires an allowlisted, authorized target set.
  const activeAllowed = input.mode === "active" && allowed && authorized && allowlisted;

  const recommendedEngines =
    input.mode === "active"
      ? RECOMMENDED_ACTIVE_ENGINES
      : input.mode === "passive-baseline"
        ? RECOMMENDED_PASSIVE_ENGINES
        : [];

  const safetyNotes = [
    "Passive baseline scanning must run before any active scanning.",
    "Active scanning requires a written authorization, a target allowlist and a scheduled window.",
    "No exploit payloads, credential stuffing, or destructive tests are permitted by this readiness model.",
    "Runtime targets are never scanned by the default offline CLI profile.",
  ];

  return {
    schema: DAST_READINESS_SCHEMA,
    allowed: input.mode === "disabled" ? true : (input.mode === "active" ? activeAllowed : allowed),
    mode: input.mode,
    checks,
    blockers,
    requiredConsents,
    recommendedEngines,
    safetyNotes,
  };
}