---
description: "Use when a change touches Terraform, CloudFormation, cloud IAM, or reverse-proxy config. Enforces least privilege, private storage, TLS, and network boundaries (OWASP A01/A02:2025)."
applyTo: "**/*.tf,**/*.tfvars,**/terraform/**/*.json,**/infra/**/*.yaml,**/infra/**/*.yml,**/infrastructure/**/*.yaml,**/infrastructure/**/*.yml,**/nginx.conf"
---

# Infrastructure-as-Code & Cloud Security

## Scope
Applies to Terraform/HCL, CloudFormation/ARM/Bicep-adjacent YAML/JSON under `infra/`/`terraform/`, and Nginx/reverse-proxy configurations.

## Hard rules
1. **Least-privilege IAM (CWE-732)**: flag wildcard `"Action": "*"` + `"Resource": "*"`, `iam:PassRole` on `*`, `sts:AssumeRole` with unrestricted trust principals, or Azure `Owner`/GCP `roles/owner` assigned to workload identities.
2. **Private storage & backups (CWE-284)**: S3 buckets, Azure Blob containers, GCS buckets, and database snapshots must block public access (`block_public_acls = true`, `ignore_public_acls = true`) and enable server-side encryption (KMS/AES-256).
3. **Network boundaries**: flag `0.0.0.0/0` or `::/0` ingress on SSH (`22`), RDP (`3389`), databases (`5432`, `3306`, `1433`, `27017`, `6379`, `9200`), or admin panels; databases must not be `publicly_accessible = true` without strict CIDR allow-lists and TLS.
4. **Cloud Metadata SSRF defense**: AWS EC2 launch templates must require IMDSv2 (`http_tokens = "required"`).

## Review rules
- Enforce TLS 1.2+ on load balancers, CloudFront/CDN, API gateways, and Nginx (`ssl_protocols TLSv1.2 TLSv1.3`); disable weak ciphers and redirect HTTP to HTTPS.
- Nginx / proxy configs: flag missing security headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`), path-normalization alias traversal (`location /files { alias /data/; }` missing trailing slash), and missing `client_max_body_size` / rate limiting.
- Remote Terraform state must be encrypted with access restrictions; never commit `.tfvars` with real credentials.
- Enable cloud audit logging (CloudTrail, VPC Flow Logs, Azure Activity/Diagnostic logs, DB audit logs) on production infrastructure.
