---
description: "Use when a Go change touches security-relevant code: SQL, exec, HTTP clients/SSRF, templates, TLS, crypto, files, or auth middleware."
applyTo: "**/*.go"
---

# Go Security

## Scope
Applies to Go HTTP services, gRPC servers, CLI tools, workers, and libraries.

## Hard rules
1. **SQL & Command Injection (CWE-89/78)**: use positional placeholders (`$1`, `?`) in `database/sql` — never `fmt.Sprintf` or `+` in SQL; invoke `exec.Command` with explicit argument slices, never `exec.Command("sh", "-c", userCmd)`.
2. **TLS & Cryptography (CWE-295/327/338)**: never set `tls.Config{InsecureSkipVerify: true}`; use `crypto/rand` (never `math/rand`) for tokens, keys, nonces, and IDs; use `subtle.ConstantTimeCompare` for MACs/secrets and `argon2`/`bcrypt` for passwords.
3. **Path Traversal, Zip Slip & SSRF (CWE-22/918)**: validate `filepath.Clean` + `filepath.Rel` (reject `..` prefix) or `os.Root` (Go 1.24+) before serving/writing files or extracting `archive/tar`/`archive/zip`; validate outbound `http.Client` URLs and custom `DialContext` to block private/loopback/metadata IPs (`169.254.169.254`) including across redirects (`CheckRedirect`).
4. **Template XSS (CWE-79)**: use `html/template` (never `text/template`) for HTML responses; never wrap untrusted input in `template.HTML`, `template.JS`, or `template.URL`.

## Review rules
- **Auth & Access Control (CWE-862/639)**: verify auth middleware runs before route handlers and enforce tenant/owner filters in repository queries.
- **HTTP Safety & DoS (CWE-770)**: enforce `http.MaxBytesReader`, `ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout`, and outbound request timeouts; validate `http.Redirect` targets against open redirects.
- **Concurrency & Secrets**: avoid data races on shared auth/session maps; never log credentials or return raw driver `err.Error()` to clients.
