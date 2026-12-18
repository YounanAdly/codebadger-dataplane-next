// src/lib/security-tools/scan-planner.ts
/**
 * Project-aware scan planning. Pure inspection: planning never runs a
 * scanner, never calls an AI provider, never downloads or installs a tool and
 * never writes to the target or tool directory.
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import type { ScanProfile, ToolDescriptor, ToolId } from "./types.ts";
import {
  TOOL_DESCRIPTORS,
  descriptorFor,
  optInToolIds,
  parseEngineList,
  profileRequestsAi,
  runsHistoryScan,
  toolsForProfile,
} from "./registry.ts";
import { resolveToolBinary, osvDatabasePresent, trivyDatabasePresent } from "./tool-discovery.ts";
import { analyzeProject, type ProjectIntelligence } from "./project-intelligence.ts";

export interface ScanPlanOptions {
  targetDir: string;
  profile?: ScanProfile;
  offline?: boolean;
  ai?: boolean;
  aiConsent?: boolean;
  /** Explicit `--engines` value or parsed `auto`/`none`/list. */
  engines?: string | string[] | null;
  /** Request a git-history scan explicitly (deep profiles do it by default). */
  history?: boolean;
  toolRoot?: string;
}

export interface PlannedEngine {
  id: ToolId;
  displayName: string;
  selected: boolean;
  source: "profile" | "explicit" | "auto" | "unavailable";
  reason: string;
  binaryPresent: boolean;
  path: string | null;
  sourceOfBinary: "cache" | "path" | "env" | "none";
  pinnedVersion: string | null;
  /** Planning does not execute binaries, so the installed version is not probed. */
  versionProbe: "not-executed-in-plan";
  license: string;
  licenseClassification: string;
  rulesLicenseClassification: string;
  commercialEligibility: ToolDescriptor["commercialEligibility"];
  requiredUserActions: string[];
  offlineCapable: boolean;
  requiresDatabase: boolean;
  databaseStatus: "not-required" | "present" | "missing";
  outputFormat: string;
  failureBehavior: string;
  skipBehavior: string;
  installHint: string | null;
}

export interface ScanPlan {
  schema: "codrevia.scan-plan.v1";
  targetDir: string;
  profile: ScanProfile;
  offline: boolean;
  selectionMode: "profile" | "explicit" | "auto" | "none";
  selectedEngineIds: ToolId[];
  engines: PlannedEngine[];
  notSelectedOptInEngines: Array<{ id: ToolId; reason: string; projectEvidence: string[] }>;
  project: ProjectIntelligence;
  ai: {
    requested: boolean;
    profileRequestsAi: boolean;
    consentProvided: boolean;
    /** True only for what the plan would allow; planning never calls AI. */
    wouldEnable: boolean;
    limitations: string[];
  };
  historyScan: boolean;
  nativeChecks: true;
  noSideEffects: true;
  limitations: string[];
  nextActions: string[];
}

function unavailableReason(descriptor: ToolDescriptor, toolRoot: string): { present: boolean; path: string | null; source: "cache" | "path" | "env" | "none" } {
  const resolved = resolveToolBinary(descriptor.id, { rootDir: toolRoot });
  return resolved
    ? { present: true, path: resolved.path, source: resolved.source }
    : { present: false, path: null, source: "none" };
}

function databaseStatus(descriptor: ToolDescriptor, toolRoot: string): "not-required" | "present" | "missing" {
  if (!descriptor.requiresDatabase) return "not-required";
  if (descriptor.id === "osv-scanner") return osvDatabasePresent() ? "present" : "missing";
  if (descriptor.id === "trivy") return trivyDatabasePresent(toolRoot) ? "present" : "missing";
  return "missing";
}

function installHint(descriptor: ToolDescriptor): string {
  return `Not installed. Explicitly install pinned ${descriptor.id}@${descriptor.pinnedVersion ?? "latest-approved"} from ${descriptor.installSource} into the isolated tool directory (codrevia tools install ${descriptor.id} --dry-run first). No automatic download or charge occurs.`;
}

export function planScan(options: ScanPlanOptions): ScanPlan {
  const targetDir = options.targetDir;
  if (!existsSync(targetDir)) throw new Error(`target directory does not exist: ${targetDir}`);
  const profile = options.profile ?? "standard";
  const offline = options.offline ?? false;
  const toolRoot = options.toolRoot ?? process.cwd();
  const project = analyzeProject(targetDir);

  const requested = parseEngineList(options.engines ?? null);
  const profileEngines = toolsForProfile(profile);
  let selectionMode: ScanPlan["selectionMode"];
  let selected: ToolId[];
  const sourceById = new Map<ToolId, PlannedEngine["source"]>();
  const reasonById = new Map<ToolId, string>();

  if (requested === "none") {
    selectionMode = "none";
    selected = [];
  } else if (requested === "auto") {
    selectionMode = "auto";
    selected = [...new Set([...profileEngines, ...project.recommendedEngines])];
    for (const id of selected) {
      const isProfile = profileEngines.includes(id);
      sourceById.set(id, isProfile ? "profile" : "auto");
      reasonById.set(id, isProfile ? "included by scan profile" : `recommended by explicit project evidence: ${(project.engineReasons[id] ?? ["project metadata"]).join("; ")}`);
    }
  } else if (Array.isArray(requested)) {
    selectionMode = "explicit";
    selected = requested;
    for (const id of selected) {
      sourceById.set(id, "explicit");
      reasonById.set(id, "selected explicitly by --engines");
    }
  } else {
    selectionMode = "profile";
    selected = profileEngines;
    for (const id of selected) {
      sourceById.set(id, "profile");
      reasonById.set(id, `included by the ${profile} profile (default engines are unchanged)`);
    }
  }

  const engines: PlannedEngine[] = selected.map((id) => {
    const descriptor = descriptorFor(id);
    const found = unavailableReason(descriptor, toolRoot);
    return {
      id,
      displayName: descriptor.displayName,
      selected: true,
      source: sourceById.get(id) ?? "profile",
      reason: reasonById.get(id) ?? "",
      binaryPresent: found.present,
      path: found.path,
      sourceOfBinary: found.source,
      pinnedVersion: descriptor.pinnedVersion,
      versionProbe: "not-executed-in-plan",
      license: descriptor.license,
      licenseClassification: descriptor.licenseClassification,
      rulesLicenseClassification: descriptor.rulesLicenseClassification,
      commercialEligibility: descriptor.commercialEligibility,
      requiredUserActions: descriptor.requiredUserActions,
      offlineCapable: descriptor.offlineCapable,
      requiresDatabase: descriptor.requiresDatabase,
      databaseStatus: databaseStatus(descriptor, toolRoot),
      outputFormat: descriptor.outputFormat,
      failureBehavior: descriptor.failureBehavior,
      skipBehavior: descriptor.skipBehavior,
      installHint: found.present ? null : installHint(descriptor),
    };
  });

  const notSelectedOptInEngines = optInToolIds()
    .filter((id) => !selected.includes(id))
    .map((id) => ({
      id,
      reason: project.recommendedEngines.includes(id)
        ? `project evidence suggests this engine, but it is opt-in; add --engines ${id} or --engines auto`
        : "opt-in engine; no explicit project evidence requested it",
      projectEvidence: project.engineReasons[id] ?? [],
    }));

  const limitations: string[] = [];
  const aiLimitations: string[] = [];
  const aiRequested = options.ai ?? false;
  if (offline && aiRequested) {
    limitations.push("offline mode refuses AI analysis; drop --ai or drop --offline");
  }
  if (aiRequested && !(options.aiConsent ?? false)) {
    aiLimitations.push("AI requested without --ai-consent; no source code will be transmitted");
  } else if (aiRequested && offline) {
    aiLimitations.push("AI refused because offline mode is active");
  } else if (aiRequested) {
    aiLimitations.push("AI would require the explicit consent flow and configured server-side transport at run time; planning made no request");
  } else if (profileRequestsAi(profile)) {
    aiLimitations.push(`profile ${profile} requests AI, but actual AI analysis still requires --ai --ai-consent and configured project disclosure/revision`);
  }

  if (offline) {
    for (const engine of engines) {
      if (!engine.offlineCapable) limitations.push(`${engine.id} is not offline-capable and would be skipped`);
      if (engine.requiresDatabase && engine.databaseStatus === "missing") {
        limitations.push(`${engine.id} requires a local vulnerability database which is missing; offline results would be incomplete`);
      }
    }
  }
  if (project.truncated) limitations.push("project inventory was capped; large repositories may have additional files");
  if (project.scannedFiles === 0) limitations.push("no non-excluded source or manifest files were found; coverage would be empty");

  const nextActions: string[] = [];
  if (engines.some((engine) => !engine.binaryPresent)) {
    const missing = engines.filter((engine) => !engine.binaryPresent).map((engine) => engine.id);
    nextActions.push(`Missing engines (${missing.join(", ")}) will be reported as unavailable/skipped; install explicitly with 'codrevia tools install <engine> --dry-run' or continue without them.`);
  }
  for (const engine of engines) {
    if (engine.requiredUserActions.length > 0) {
      nextActions.push(`${engine.id} requires user action before use: ${engine.requiredUserActions.join("; ")}`);
    }
  }
  if (project.recommendedEngines.length > 0 && selectionMode === "profile") {
    nextActions.push(`Optional project-relevant engines: ${project.recommendedEngines.join(", ")}. Run with --engines auto to opt in.`);
  }
  nextActions.push("Run the scan with the same options without --plan; add --no-sync to keep the journal local first.");

  return {
    schema: "codrevia.scan-plan.v1",
    targetDir,
    profile,
    offline,
    selectionMode,
    selectedEngineIds: selected,
    engines,
    notSelectedOptInEngines,
    project,
    ai: {
      requested: aiRequested,
      profileRequestsAi: profileRequestsAi(profile),
      consentProvided: !!options.aiConsent,
      wouldEnable: aiRequested && !!options.aiConsent && !offline,
      limitations: aiLimitations,
    },
    historyScan: options.history ?? runsHistoryScan(profile),
    nativeChecks: true,
    noSideEffects: true,
    limitations,
    nextActions,
  };
}

/**
 * Resolve the engine list the orchestrator should actually run. Explicit
 * `engines` is honoured; omitted/null preserves the original profile mapping.
 * `auto` adds project-intelligence recommendations only when explicitly asked.
 */
export function resolveEnginesForScan(input: {
  targetDir: string;
  profile: ScanProfile;
  engines?: string | string[] | null;
}): { engines: ToolId[]; selectionMode: ScanPlan["selectionMode"]; project: ProjectIntelligence | null } {
  const requested = parseEngineList(input.engines ?? null);
  if (requested === null) {
    return { engines: toolsForProfile(input.profile), selectionMode: "profile", project: null };
  }
  const project = analyzeProject(input.targetDir);
  if (requested === "none") return { engines: [], selectionMode: "none", project };
  if (requested === "auto") {
    return {
      engines: [...new Set([...toolsForProfile(input.profile), ...project.recommendedEngines])],
      selectionMode: "auto",
      project,
    };
  }
  return { engines: requested, selectionMode: "explicit", project };
}

export { TOOL_DESCRIPTORS };
