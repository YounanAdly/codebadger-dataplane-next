# DevOps, Cloud, Infrastructure & CI/CD Security Rules

Platform detection signals: `Dockerfile*`, `docker-compose*.yml`, `*.tf`, `*.tfvars`, `.github/workflows/*.yml`, `azure-pipelines*.yml`, `.gitlab-ci.yml`, `k8s/**/*.yaml`, `Chart.yaml`, `nginx.conf`.

This file is the **loading index** for DevOps, Infrastructure-as-Code, container, and CI/CD security rules. The rule loader reads the `## Instruction files` section below and inlines every referenced instruction file whose `applyTo` scope matches the changed files. The baseline rules below always load.

## Instruction files

Independent, self-contained instruction packages under `.github/instructions/devops/`:

- .github/instructions/devops/containers-k8s.instructions.md — Dockerfiles, Docker Compose, Kubernetes pods/RBAC/NetworkPolicies, container hardening
- .github/instructions/devops/iac-cloud.instructions.md — Terraform, CloudFormation, IAM least privilege, storage exposure, TLS, network boundaries
- .github/instructions/devops/cicd-supply-chain.instructions.md — GitHub Actions, GitLab CI, Azure Pipelines, OWASP CI/CD Top 10, artifact/action pinning

## Baseline rules (always loaded)

1. Never embed secrets, cloud keys, private keys, registry tokens, or database passwords in Dockerfiles (`ARG`/`ENV`), Terraform `.tf`/`.tfvars`, Kubernetes manifests, or CI pipelines — use OIDC federation and secret managers.
2. Enforce least privilege across cloud IAM, Kubernetes RBAC, and CI/CD tokens (`permissions: contents: read`); flag wildcard `*` actions/resources or `write-all`.
3. Never run containers as `root` or with `privileged: true`, host namespace sharing (`hostPID`/`hostNetwork`), or `/var/run/docker.sock` mounts without documented break-glass justification.
4. Never expose administrative interfaces, databases, caches, or internal management ports (`22`, `3389`, `5432`, `3306`, `27017`, `6379`, `9200`) to `0.0.0.0/0` or `::/0`.
5. Prevent CI/CD script injection (OWASP CICD-SEC-4): never interpolate untrusted PR/issue/commit expressions directly in shell `run:` commands; never execute untrusted fork code under `pull_request_target`.
6. Pin base images, third-party CI actions, and external installers by digest/commit SHA; never pipe unverified remote scripts (`curl | sh`) in builds.
7. Require encryption in transit (TLS 1.2+) and encryption at rest for cloud storage, databases, backups, and Terraform state.
8. Reverse proxies and ingress configs (`nginx.conf`, ingress annotations) must enforce TLS, security headers (`HSTS`, `X-Content-Type-Options`, `CSP`, `X-Frame-Options`), and body/rate limits.

Severity guide:
- **critical**: hardcoded cloud/CI secrets, CI script injection / `pull_request_target` RCE, IAM `*/*` wildcards, public storage buckets with sensitive data, privileged containers / Docker socket mounts, open DB/SSH to `0.0.0.0/0`.
- **high**: containers running as root, missing Kubernetes securityContext/NetworkPolicies, unencrypted databases/backups, unpinned mutable actions (`@main`), missing TLS/security headers.
- **medium**: missing resource limits, floating `:latest` image tags, overly broad egress rules, missing audit logging.
- **low**: readability, image layer caching optimizations.
