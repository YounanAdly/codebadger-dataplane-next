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
  type SecurityRuleMatch,
  type SecurityScanContext,
} from "../security-rules/types.ts";

const JS_VERIFY_CALL =
  /(?:\b(?:jsonwebtoken|jwt|jose)\s*\.\s*(?:verify|jwtVerify)\s*\(|\b(?:jwtVerify|jwt_verify)\s*\()/;

/**
 * Destructured `verify` bindings only count when the module is explicitly
 * imported from a JWT library, e.g.
 *   const { verify } = require("jsonwebtoken");
 *   const { verify: verifyJwt } = require("jsonwebtoken");
 *   import { verify } from "jsonwebtoken";
 *   import { jwtVerify as verifyJwt } from "jose";
 */
function destructuredVerifyNames(fileText: string): RegExp | null {
  const names = new Set<string>();
  const cjs = /(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*["'](?:jsonwebtoken|jose)["']\s*\)/g;
  for (const match of fileText.matchAll(cjs)) {
    for (const part of match[1].split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const [original, alias] = trimmed.split(/\s*:\s*/);
      if (/^(?:verify|jwtVerify)$/.test(original.trim())) names.add((alias ?? original).trim());
    }
  }
  const esm = /import\s*\{([^}]*)\}\s*from\s*["'](?:jsonwebtoken|jose)["']/g;
  for (const match of fileText.matchAll(esm)) {
    for (const part of match[1].split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const [original, alias] = trimmed.split(/\s+as\s+/);
      if (/^(?:verify|jwtVerify)$/.test(original.trim())) names.add((alias ?? original).trim());
    }
  }
  if (names.size === 0) return null;
  const escaped = [...names].map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`\\b(?:${escaped.join("|")})\\s*\\(`);
}

function hasJwtLibraryImport(fileText: string): boolean {
  return /(?:require\(|from\s+)["'](?:jsonwebtoken|jose|jwt)["']/.test(fileText) ||
    /(?:^|\n)\s*import\s+jwt\b/.test(fileText);
}

/** Collect the full call expression starting at `lineIndex` (balanced parentheses). */
function collectCall(lines: Array<{ content: string }>, start: number): string {
  const out: string[] = [];
  let depth = 0;
  let seenParen = false;
  for (let index = start; index < Math.min(lines.length, start + 24); index++) {
    const content = lines[index]?.content ?? "";
    out.push(content);
    for (const char of content) {
      if (char === "(") {
        depth += 1;
        seenParen = true;
      } else if (char === ")") {
        depth -= 1;
      }
    }
    if (seenParen && depth <= 0) break;
    // A single-line call without balanced tracking still stops at the statement end.
    if (!seenParen && /;\s*$/.test(content)) break;
  }
  return out.join("\n");
}

/** Explicit audience/issuer bindings in a call or nearby options declaration. */
function hasAudienceBinding(text: string): boolean {
  return (
    /\baudience\s*(?:[:,}=]|\s*$)/m.test(text) ||
    /["']aud["']\s*:/.test(text) ||
    /\baud\s*[:=]\s*["'`]/.test(text) ||
    /\bverify_aud\b/.test(text) ||
    /\brequireAudience\b/i.test(text)
  );
}

function hasIssuerBinding(text: string): boolean {
  return (
    /\bissuer\s*(?:[:,}=]|\s*$)/m.test(text) ||
    /["']iss["']\s*:/.test(text) ||
    /\biss\s*[:=]\s*["'`]/.test(text) ||
    /\brequireIssuer\b/i.test(text)
  );
}

/** Pull a simple options identifier from the third/final argument and find its declaration. */
function optionsDeclarationText(callText: string, contextText: string): string {
  const identifier = callText.match(/,\s*([A-Za-z_$][\w$]*)\s*\)/);
  if (!identifier) return "";
  const name = identifier[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const declaration = new RegExp(
    `(?:const|let|var|options\\s*=|verifyOptions\\s*=)[^;\\n]*\\b${name}\\b[^;]*`,
    "g",
  );
  const matches = [...contextText.matchAll(declaration)].map((match) => match[0]);
  return matches.join("\n");
}

function checkJavaScript(ctx: SecurityScanContext): SecurityRuleMatch | null {
  const fileText = (ctx.fileLines ?? ctx.nearbyLines ?? []).map((line) => line.content).join("\n");
  const direct = JS_VERIFY_CALL.test(ctx.content);
  let destructuredCall = false;
  if (!direct) {
    const names = destructuredVerifyNames(fileText);
    if (names && names.test(ctx.content) && hasJwtLibraryImport(fileText)) destructuredCall = true;
  }
  if (!direct && !destructuredCall) return null;

  const callText = collectCall(ctx.nearbyLines, ctx.lineIndex);
  const contextStart = Math.max(0, ctx.lineIndex - 18);
  const contextEnd = Math.min(ctx.nearbyLines.length, ctx.lineIndex + 18);
  const nearby = ctx.nearbyLines
    .slice(contextStart, contextEnd)
    .filter((line) => ctx.nearbyLines[ctx.lineIndex]?.hunkIndex === undefined || line.hunkIndex === ctx.nearbyLines[ctx.lineIndex]?.hunkIndex)
    .map((line) => line.content)
    .join("\n");
  const optionsText = `${callText}\n${optionsDeclarationText(callText, nearby)}`;

  const misses: string[] = [];
  if (!hasAudienceBinding(optionsText)) misses.push("audience");
  if (!hasIssuerBinding(optionsText)) misses.push("issuer");
  if (misses.length === 0) return null;
  return {
    hit: ctx.content.trim().slice(0, 160),
    detail: `The JWT verification call has no explicit ${misses.join(" or ")} binding in the call or its visible options declaration.`,
    evidenceLines: [ctx.lineNumber],
  };
}

function checkPython(ctx: SecurityScanContext): SecurityRuleMatch | null {
  let callLine = false;
  let callText = "";
  if (/\bjwt\s*\.\s*decode\s*\(/.test(ctx.content)) {
    callLine = true;
    callText = collectCall(ctx.nearbyLines, ctx.lineIndex);
  } else if (/\bdecode\s*\(/.test(ctx.content)) {
    const fileText = (ctx.fileLines ?? []).map((line) => line.content).join("\n");
    if (/from\s+jwt\s+import\s+(?:[^#\n]*,\s*)?decode\b|import\s+jwt\b/.test(fileText)) {
      callLine = true;
      callText = collectCall(ctx.nearbyLines, ctx.lineIndex);
    }
  }
  if (!callLine) return null;
  const misses: string[] = [];
  if (!/\baudience\s*=/.test(callText) && !/\bverify_aud\b/.test(callText)) misses.push("audience");
  if (!/\bissuer\s*=/.test(callText) && !/\bverify_iss\b/.test(callText)) misses.push("issuer");
  if (misses.length === 0) return null;
  return {
    hit: ctx.content.trim().slice(0, 160),
    detail: `PyJWT decode has no explicit ${misses.join(" or ")} check in the call.`,
    evidenceLines: [ctx.lineNumber],
  };
}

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
    // C# is intentionally excluded: no independent C# JWT verifier evidence is
    // tested in this phase, so a dead branch is not kept as claimed coverage.
    filePattern: /\.(?:[cm]?[jt]sx?|py)$/i,
    ruleRef: "OWASP ASVS V3.5.3 · RFC 7519 §4.1.3 (aud) §4.1.1 (iss)",
    description:
      "A JSON Web Token is verified without an explicit `audience` and `issuer` binding in the call or its visible options object. A token minted for a different service or issuer that shares the signing key can then be accepted.",
    remediation:
      "Pass an options object with the expected `audience` and `issuer` to verify, for example `jwt.verify(token, key, { algorithms: ['RS256'], audience: 'api', issuer: 'https://issuer' })`. In PyJWT pass `audience=` and `issuer=` to `jwt.decode`.",
    verificationGuidance:
      "Mint a token with a different `aud`/`iss` and assert the verifier rejects it with an error. Confirm `jwt.decode` alone is never used as an authentication check in JavaScript.",
    falsePositiveNotes:
      "Wrappers that hard-code audience and issuer inside a shared helper can make the call site look unbound; options built dynamically outside the visible window may also be missed.",
    falseNegativeLimitations:
      "Audience/issuer checks performed by separate downstream middleware or through heavily indirected options objects are not detected. JavaScript `jwt.decode` is not a signature-verifying call and is not covered by this rule.",
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_sheet.html",
      "https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3",
    ],
    match: (ctx) => {
      if (isTestOrFixturePath(ctx.filePath)) return null;
      if (/\.py$/i.test(ctx.filePath)) return checkPython(ctx);
      return checkJavaScript(ctx);
    },
  },
]);
