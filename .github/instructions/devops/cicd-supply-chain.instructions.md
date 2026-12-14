---
description: "Use when a change touches CI/CD pipeline definitions (GitHub Actions, Azure Pipelines, GitLab CI). Enforces OWASP Top 10 CI/CD Security Risks."
applyTo: "**/.github/workflows/*.yml,**/.github/workflows/*.yaml,**/azure-pipelines*.yml,**/azure-pipelines*.yaml,**/.gitlab-ci.yml,**/.gitlab-ci.yaml"
---

# CI/CD & Supply-Chain Security

## Scope
Applies to GitHub Actions workflows, Azure Pipelines, and GitLab CI definitions (OWASP CICD-SEC-1 through CICD-SEC-10).

## Hard rules
1. **No script injection (CICD-SEC-4, CWE-78)**: never place untrusted expressions (`${{ github.event.pull_request.title }}`, `body`, `comment.body`, `head_ref`, commit messages) directly inside `run:` shell commands — pass via `env:` and double-quote `"$VAR"`.
2. **Safe `pull_request_target` (CICD-SEC-4)**: never checkout and execute code from `github.event.pull_request.head.*` inside a `pull_request_target` workflow that has secrets or write permissions.
3. **Minimal token permissions (CICD-SEC-2, CWE-250)**: set explicit minimal `permissions:` at workflow/job level (default `contents: read`); never use `permissions: write-all`.
4. **No secret leakage in logs or artifacts (CICD-SEC-6)**: never echo secrets, pass secrets as CLI arguments visible to `ps`, or upload `.env`/credential files as build artifacts.

## Review rules
- Pin third-party GitHub Actions to full 40-char commit SHAs (`uses: org/action@<sha>`) — flag mutable `@main`/`@master` references (CICD-SEC-8).
- Prefer OIDC federation (`id-token: write` scoped to deploy jobs only) over long-lived cloud static keys.
- Production deployment jobs should require environment protection rules / manual approvals and restrict branch refs (CICD-SEC-1, CICD-SEC-5).
- Verify lockfile integrity (`npm ci`, `pip install --require-hashes`, `go mod verify`) and artifact provenance/signing (SBOM / cosign / SLSA where adopted — CICD-SEC-9).
