// src/lib/reviewer-core/additional-security-rules/additional-cloud-rules.ts
/**
 * Additional cloud SDK rules — ADDITIVE ONLY.
 */

import { defineSecurityRules, isTestOrFixturePath } from "../security-rules/types.ts";

export const ADDITIONAL_CLOUD_RULES = defineSecurityRules([
  {
    id: "sec-add-s3-putobject-public-acl",
    name: "S3 object written with a public ACL from application code",
    domain: "cloud-iac-cicd",
    cwe: ["CWE-284", "CWE-732"],
    owasp: ["A01:2025"],
    capec: ["CAPEC-122"],
    severity: "high",
    confidence: "high",
    exploitability: "moderate",
    exposure: "public",
    detectionMethod: "deterministic-pattern",
    languages: ["javascript", "typescript", "python", "java", "go", "php", "ruby", "csharp"],
    frameworks: ["aws-sdk", "boto3"],
    filePattern: /\.(?:[cm]?[jt]sx?|py|java|go|php|rb|cs)$/i,
    ruleRef: "AWS S3 ACL best practice · OWASP ASVS V8.3.4",
    description:
      "An S3 upload sets `ACL: public-read` (or `public-read-write`) from application code. Every uploaded object is world readable, which usually leaks user documents.",
    remediation:
      "Remove the ACL argument and keep buckets private with Block Public Access. Serve files through a short-lived presigned URL or an authenticated proxy instead.",
    verificationGuidance:
      "Upload a test object, fetch its URL without credentials, and assert a 403 response.",
    falsePositiveNotes:
      "Public marketing assets sometimes need public ACLs; scope them to a dedicated static bucket with a path filter.",
    falseNegativeLimitations:
      "Bucket policies and Block Public Access settings live in IaC and are not visible to this rule.",
    references: [
      "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
      "https://cwe.mitre.org/data/definitions/732.html",
    ],
    match: (ctx) => {
      if (isTestOrFixturePath(ctx.filePath)) return null;
      if (!/ACL\s*[:=]\s*["']public-(?:read|read-write)["']/i.test(ctx.content)) return null;
      if (!/(?:s3|bucket|putObject|upload|PutObject|put_object)/i.test(ctx.content)) {
        // The ACL argument alone is decisive only inside an upload call window.
        return null;
      }
      return {
        hit: ctx.content.trim().slice(0, 160),
        detail: "The upload grants a public ACL to the stored object.",
        evidenceLines: [ctx.lineNumber],
      };
    },
  },
]);
