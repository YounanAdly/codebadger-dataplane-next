// src/lib/security-tools/registry.ts
/**
 * Static registry of the scanners Codrevia knows how to drive.
 *
 * A tool only appears here when a real adapter exists and the binary can be
 * invoked locally. Descriptors carry licence and capability metadata so the
 * `tools doctor` output is honest about what each scanner can and cannot do.
 */

import type { ScanProfile, ToolDescriptor, ToolId } from "./types.ts";

export const TOOL_DESCRIPTORS: ToolDescriptor[] = [
  {
    id: "semgrep",
    displayName: "Semgrep Community Edition",
    license: "LGPL-2.1 (CE)",
    homepage: "https://github.com/semgrep/semgrep",
    categories: ["SAST", "pattern matching", "taint (intra-file/pro)"],
    languages: ["javascript", "typescript", "python", "java", "go", "php", "ruby", "c", "cpp", "csharp", "kotlin", "rust", "solidity"],
    offlineCapable: true,
    requiresDatabase: false,
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    executesProjectCode: false,
  },
  {
    id: "trivy",
    displayName: "Trivy",
    license: "Apache-2.0",
    homepage: "https://trivy.dev/",
    categories: ["SCA", "secrets", "IaC misconfiguration", "container config"],
    languages: ["any"],
    offlineCapable: true,
    requiresDatabase: true,
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    executesProjectCode: false,
  },
  {
    id: "gitleaks",
    displayName: "Gitleaks",
    license: "MIT",
    homepage: "https://github.com/gitleaks/gitleaks",
    categories: ["secrets", "git history"],
    languages: ["any"],
    offlineCapable: true,
    requiresDatabase: false,
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    executesProjectCode: false,
  },
  {
    id: "osv-scanner",
    displayName: "OSV-Scanner",
    license: "Apache-2.0",
    homepage: "https://google.github.io/osv-scanner/",
    categories: ["SCA", "CVE advisory matching", "SBOM"],
    languages: ["any"],
    offlineCapable: true,
    requiresDatabase: true,
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    executesProjectCode: false,
  },
];

export const TOOL_IDS: ToolId[] = TOOL_DESCRIPTORS.map((descriptor) => descriptor.id);

/** Version probe arguments per tool, shared by `tools list` and the scan planner. */
export const TOOL_VERSION_PROBES: Record<ToolId, string[]> = {
  semgrep: ["--version"],
  trivy: ["--version"],
  gitleaks: ["version"],
  "osv-scanner": ["--version"],
};

export function descriptorFor(id: ToolId): ToolDescriptor {
  const found = TOOL_DESCRIPTORS.find((descriptor) => descriptor.id === id);
  if (!found) throw new Error(`unknown tool: ${id}`);
  return found;
}

/** Which external tools a profile runs. `light` stays native-only. */
export function toolsForProfile(profile: ScanProfile): ToolId[] {
  if (profile === "light") return [];
  return ["semgrep", "trivy", "gitleaks", "osv-scanner"];
}

/** `deep*` profiles additionally scan git history for leaked credentials. */
export function runsHistoryScan(profile: ScanProfile): boolean {
  return profile === "deep" || profile === "deep-hybrid";
}

export function profileRequestsAi(profile: ScanProfile): boolean {
  return profile.startsWith("hybrid");
}
