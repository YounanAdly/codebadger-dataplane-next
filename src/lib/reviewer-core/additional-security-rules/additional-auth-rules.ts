/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/reviewer-core/additional-security-rules/additional-auth-rules.ts
/**
 * Additional authentication rules — ADDITIVE ONLY.
 *
 * These are new rule IDs. No existing rule definition is modified, renamed or
 * re-scoped by this module.
 */

import {
  defineSecurityRules,
  isTestOrFixturePath,
  windowText,
} from "../security-rules/types.ts";

export const ADDITIONAL_AUTH_RULES = defineSecurityRules([
  {
    id: "sec-add-jwt-verify-missing-audience-issuer",
    name: "JWT verified without audience or issuer binding",
    domain: "auth",
    cwe: ["CWE-345", "CWE-863"],
    owasp: ["A07:2025", "API2:2023"],
    capec: ["CAPEC-121"],
    severity: "medium",
    confidence: "medium",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript", "python"],
    frameworks: ["jsonwebtoken", "jose", "pyjwt"],
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    ruleRef: "OWASP ASVS V3.5.3 · RFC 7519 §4.1.3 (aud) §4.1.1 (iss)",
    description:
      "A JSON Web Token is verified without the `audience` and `issuer` options. A token minted for a different service that shares the signing key is then accepted, which lets one service's token be replayed against another.",
    remediation:
      "Pass an options object with the expected `audience` and `issuer` to the verify call, for example `jwt.verify(token, key, { algorithms: ['RS256'], audience: 'api', issuer: 'https://issuer' })`.",
    verificationGuidance:
      "Mint a token with a different `aud`/`iss` and assert the verifier rejects it with an error.",
    falsePositiveNotes:
      "Frameworks that hard-code audience and issuer inside a wrapper (for example `jwtVerify` from a shared auth helper) can make the call site look unbound.",
    falseNegativeLimitations:
      "Audience checks performed by a separate downstream middleware are not detected.",
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_sheet.html",
      "https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3",
    ],
    match: (ctx) => {
      if (isTestOrFixturePath(ctx.filePath)) return null;
      if (!/\b(?:jwt|jose)\s*\.\s*(?:verify|decode)\s*\(|\bjwtVerify\s*\(|JWTSecurityTokenHandler|jwt\.decode\(/i.test(ctx.content)) return null;
      const window = windowText(ctx, 1, 3);
      // Explicit binding, or a wrapper that does it for us.
      if (/\b(?:audience|issuer|aud|iss)\s*[:=]|verify_aud|requireAudience/i.test(window)) return null;
      return {
        hit: ctx.content.trim().slice(0, 160),
        detail: "The verify call has no audience/issuer binding in the surrounding statements.",
        evidenceLines: [ctx.lineNumber],
      };
    },
  },
]);
