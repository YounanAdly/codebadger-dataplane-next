---
description: "Use when a change touches Dockerfiles, Docker Compose, Kubernetes manifests, or Helm charts. Enforces container and cluster hardening (OWASP A02:2025, CWE-250)."
applyTo: "**/Dockerfile*,**/docker-compose*.yml,**/docker-compose*.yaml,**/k8s/**/*.yaml,**/k8s/**/*.yml,**/kubernetes/**/*.yaml,**/kubernetes/**/*.yml,**/manifests/**/*.yaml,**/manifests/**/*.yml,**/helm/**/*.yaml,**/helm/**/*.yml,**/charts/**/*.yaml,**/Chart.yaml"
---

# Containers & Kubernetes Security

## Scope
Applies to Dockerfiles, Compose files, Kubernetes manifests, and Helm charts.

## Hard rules
1. **Non-root execution (CWE-250)**: production Dockerfiles must drop privileges via a non-root `USER`; Kubernetes workloads set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `privileged: false`, and `capabilities.drop: ["ALL"]`.
2. **No host escapes**: flag `privileged: true`, `hostPID: true`, `hostIPC: true`, `hostNetwork: true`, `hostPath` mounts of sensitive directories, and `/var/run/docker.sock` mounts.
3. **No secrets in image layers (CWE-798)**: never pass secrets in Dockerfile `ARG`/`ENV` or `COPY .env` — use BuildKit `--mount=type=secret` for build-time secrets and runtime secret stores.
4. **No unverified remote execution (CWE-494)**: flag `curl ... | sh` / `wget ... | bash` without checksum/signature verification.

## Review rules
- Pin base images with explicit versions or digests (`node:22-alpine@sha256:...`); flag `:latest`.
- Prefer multi-stage builds and minimal runtime images (distroless/alpine) without compilers or shells where feasible.
- Kubernetes RBAC: flag `ClusterRole` / `Role` granting `*` verbs, `secrets` read across all namespaces, or `pods/exec` broadly; set `automountServiceAccountToken: false` when pods don't call the Kubernetes API.
- Require `resources.limits` (CPU/memory) and `readOnlyRootFilesystem: true` where compatible; verify NetworkPolicies restrict ingress/egress for sensitive workloads.
- Flag `COPY . .` without a `.dockerignore` excluding `.git`, `.env`, keys, and local credentials.
