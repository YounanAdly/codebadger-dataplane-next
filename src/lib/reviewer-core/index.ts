// Codrevia AI Review Core Engine

export { loadConfig } from './config';
export { collectDiff } from './diff';
export { buildSystemPrompt, buildUserPrompt } from './prompt';
export { createProvider } from './providers';
export { detectPlatform } from './platforms';
export {
  runReview,
  findingsToComments,
  renderSummary,
  mergeFindings,
  computeVerdict,
  fingerprintOf,
} from './review-runner';
export {
  scanDiff,
  scanFileContent,
  validateScope,
  suggestPrTitle,
  SECURITY_RULES,
  scanSecurityLines,
  scanDiffManifests,
  extractDiffLinesWithContext,
} from './rules-scanner';
export {
  SECURITY_DOMAIN_ORDER,
  SECURITY_DOMAIN_LABELS,
  SECURITY_RULES_BY_DOMAIN,
  SECURITY_RULE_MAP,
  SECURITY_RULE_ID_ALIASES,
  resolveSecurityRuleId,
  getSecurityCatalogSummary,
} from './security-rules';
export { computeSecurityRiskScore, normalizeSecuritySeverity, normalizeSecurityConfidence } from './security-scoring';
export {
  assessRepository,
  discoverRepositoryFiles,
  scanDependencyManifests,
  MANIFEST_SECURITY_RULES_CATALOG,
  parseSarifFindings,
  detectExternalScanners,
  renderRepositoryAssessmentMarkdown,
} from './repo-assessment';
