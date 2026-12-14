---
description: "Use when a Ruby/Rails change touches security-relevant code: ActiveRecord SQL, strong params, auth policies, deserialization, ERB XSS, exec, or SSRF."
applyTo: "**/*.rb,**/*.erb"
---

# Ruby & Rails Security

## Scope
Applies to Ruby on Rails, Sinatra, Hanami, and standalone Ruby applications.

## Hard rules
1. **SQL, Command & Dynamic Dispatch Injection (CWE-89/78/94)**: never interpolate `#{...}` in ActiveRecord `where`, `order`, `find_by_sql`, `select`, or `execute`; never interpolate user input into `system()`, `exec()`, backticks, `IO.popen`, or `Kernel.open` (use `File.open` and multi-arg `system("cmd", arg)`); never pass user input to `eval`, `send`/`public_send`, or `constantize`.
2. **Deserialization (CWE-502)**: never call `Marshal.load`/`Marshal.restore` or `YAML.load` on untrusted data — use `JSON.parse` or `YAML.safe_load`.
3. **Authorization & Strong Parameters (CWE-862/639/915)**: enforce Pundit/CanCanCan/ActionPolicy scoping (`policy_scope`, `authorize`) on every action; never use `permit!` or pass raw `params` into `create`/`update`.
4. **XSS & CSRF (CWE-79/352)**: never call `.html_safe` or `raw()` on user-controlled values in ERB/helpers (use `sanitize` with an allow-list if rich HTML is required); flag `skip_before_action :verify_authenticity_token` unless explicitly on a stateless non-cookie API namespace.

## Review rules
- **Open Redirect & SSRF (CWE-601/918)**: reject `redirect_to params[:url]` without `allow_other_host: false` / allow-list validation; guard `Net::HTTP`/`Faraday`/`HTTParty` calls on user-provided URLs against internal/metadata IPs.
- **Files, Secrets & Crypto**: canonicalize paths before `send_file`; use `SecureRandom` and `ActiveSupport::SecurityUtils.secure_compare` for tokens/HMACs; never commit secrets outside encrypted Rails credentials.
