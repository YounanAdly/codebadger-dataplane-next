/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/reviewer-core/additional-security-rules/additional-api-rules.ts
/**
 * Additional API/webhook rules — ADDITIVE ONLY.
 */

import {
  defineSecurityRules,
  isTestOrFixturePath,
  windowText,
} from "../security-rules/types.ts";

export const ADDITIONAL_API_RULES = defineSecurityRules([
  {
    id: "sec-add-webhook-signature-non-constant-time-compare",
    name: "Webhook signature compared with a non-constant-time operator",
    domain: "api-security",
    cwe: ["CWE-208", "CWE-347"],
    owasp: ["A02:2025", "API8:2023"],
    capec: ["CAPEC-462"],
    severity: "medium",
    confidence: "medium",
    exploitability: "high_complexity",
    exposure: "public",
    detectionMethod: "deterministic-pattern",
    languages: ["javascript", "typescript", "python", "php", "ruby"],
    frameworks: ["stripe", "github", "generic-hmac"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|php|rb)$/i,
    ruleRef: "CWE-208 · OWASP WSTG-CRYP-01",
    description:
      "A webhook HMAC signature is compared with `==` / `===` / `==` on strings. String comparison exits at the first differing byte, so the response time leaks how many bytes are correct and an attacker can forge a signature byte by byte.",
    remediation:
      "Compare digests with a constant-time function: `crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'))` in Node, `hmac.compare_digest` in Python, or `hash_equals` in PHP. Check lengths first.",
    verificationGuidance:
      "Send a webhook with a wrong signature and confirm it is rejected; review that the comparison uses a constant-time primitive.",
    falsePositiveNotes:
      "A `===` on two digests produced by a safe wrapper that already used `timingSafeEqual` will not match this rule because the window contains the safe call.",
    falseNegativeLimitations:
      "Custom comparison helpers in another file are not detected.",
    references: [
      "https://cwe.mitre.org/data/definitions/208.html",
      "https://nodejs.org/api/crypto.html#cryptotimingsafeequala-b",
    ],
    match: (ctx) => {
      if (isTestOrFixturePath(ctx.filePath)) return null;
      if (!/(?:sig(?:nature)?|hmac|digest)\w*\s*===?\s*[\w.[\]()'"]+/i.test(ctx.content)) return null;
      if (!/(?:sig(?:nature)?|hmac|digest)/i.test(ctx.content)) return null;
      const window = windowText(ctx, 3, 1);
      if (/timingSafeEqual|compare_digest|hash_equals|secureCompare|constantTimeEquals/i.test(window)) return null;
      return {
        hit: ctx.content.trim().slice(0, 160),
        detail: "Signature comparison uses a short-circuiting equality operator.",
        evidenceLines: [ctx.lineNumber],
      };
    },
  },
  {
    id: "sec-add-node-http-server-missing-request-timeout",
    name: "Node HTTP server started without request/headers timeout (slowloris)",
    domain: "api-security",
    cwe: ["CWE-400", "CWE-770"],
    owasp: ["A05:2025", "API4:2023"],
    capec: ["CAPEC-469"],
    severity: "low",
    confidence: "low",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-multiline",
    languages: ["javascript", "typescript"],
    frameworks: ["express", "http", "fastify"],
    filePattern: /\.(?:[cm]?[jt]s)$/i,
    ruleRef: "OWASP ASVS V13.1.1 · Node.js http.Server requestTimeout",
    description:
      "An HTTP server is listened on without setting `requestTimeout` and `headersTimeout`. Default header timeouts allow an attacker to hold many sockets open with slow partial requests and exhaust the connection pool.",
    remediation:
      "Set `server.requestTimeout = 30_000; server.headersTimeout = 15_000; server.keepAliveTimeout = 5_000;` before `listen`, and keep an upstream proxy timeout as a second layer.",
    verificationGuidance:
      "Open a socket, send a partial header, and confirm the server closes the connection inside the configured window.",
    falsePositiveNotes:
      "A server created in a separate bootstrap module may configure timeouts there; this rule only inspects the surrounding statements.",
    falseNegativeLimitations:
      "Proxy/CDN level timeouts and framework defaults are not visible to static analysis.",
    references: [
      "https://nodejs.org/api/http.html#serverrequesttimeout",
      "https://owasp.org/www-community/attacks/Slowloris_(HTTP)",
    ],
    match: (ctx) => {
      if (isTestOrFixturePath(ctx.filePath)) return null;
      if (!/\b(?:app|server|httpServer|fastify)\s*\.\s*listen\s*\(/i.test(ctx.content)) return null;
      const window = windowText(ctx, 40, 4);
      if (/requestTimeout|headersTimeout/i.test(window)) return null;
      return {
        hit: ctx.content.trim().slice(0, 160),
        detail: "No requestTimeout/headersTimeout assignment found near the listen call.",
        evidenceLines: [ctx.lineNumber],
      };
    },
  },
]);
