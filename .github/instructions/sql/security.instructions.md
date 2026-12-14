---
description: "SQL and database security rules: RLS tenant isolation, SECURITY DEFINER hardening, dynamic SQLi, least privilege, and TLS."
applyTo: "**/*.sql"
---

# SQL & Database Security Review Rules

Apply on all SQL migrations, stored procedures, triggers, RLS policies, and schema definitions.

1. **Row-Level Security (RLS) & Tenant Isolation (`CWE-863`, `CWE-284`, OWASP A01:2025)**:
   - Never run `DISABLE ROW LEVEL SECURITY` on multi-tenant tables. Enforce `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` where applicable.
   - Reject overly permissive write policies (`CREATE POLICY ... FOR ALL/UPDATE/DELETE USING (true)` / `WITH CHECK (true)`) on tenant-scoped tables; bind policies to `current_setting('app.tenant_id', true)` or authenticated subject claims.
2. **Dynamic SQL Injection Inside Stored Procedures (`CWE-89`)**:
   - Never concatenate variables into `EXECUTE '...' || var` (PL/pgSQL) or `EXEC('...' + @var)` (T-SQL). Use `EXECUTE '... WHERE id = $1' USING param`, `format('... %I ... %L', tbl, val)`, or parameterized `sp_executesql`.
3. **`SECURITY DEFINER` Privilege Escalation (`CWE-426`, `CWE-269`)**:
   - Every PostgreSQL `SECURITY DEFINER` function MUST explicitly pin `SET search_path = ''` (or `pg_catalog, pg_temp`) and schema-qualify object references, and revoke `EXECUTE` from `PUBLIC`.
4. **Least-Privilege Roles & Grants (`CWE-732`, `CWE-250`)**:
   - Never `GRANT ALL PRIVILEGES ... TO PUBLIC` or `anon`, and never assign `SUPERUSER` / `BYPASSRLS` to application runtime roles.
5. **Transport, Encryption & Data Exposure (`CWE-319`, `CWE-312`, `CWE-798`)**:
   - Never disable TLS (`sslmode=disable`, `Encrypt=False`) for non-local databases.
   - Never commit production customer PII, password hashes, or credentials in SQL seed/migration scripts.
