---
description: "Use when a PHP change touches security-relevant code: SQL, unserialize, file inclusion/uploads, command exec, Blade/Twig XSS, auth, or crypto."
applyTo: "**/*.php"
---

# PHP & Laravel / Symfony Security

## Scope
Applies to PHP applications including Laravel, Symfony, and vanilla PHP APIs/web apps.

## Hard rules
1. **SQL, Command & Code Injection (CWE-89/78/94)**: always use PDO prepared statements or Laravel/Doctrine parameter bindings (never interpolate `$var` in `DB::select`/`DB::raw`/`whereRaw`/`mysqli_query`); never pass variables to `exec`/`shell_exec`/`system`/`passthru`/`proc_open` without strict allow-listing + `escapeshellarg()`, and never use `eval()`/`preg_replace` `/e`.
2. **Deserialization, LFI/RFI & XXE (CWE-502/98/611)**: never call `unserialize()` on untrusted input without `['allowed_classes' => false]` (prefer `json_decode`); never pass user input to `include`/`require`/`file_get_contents` (blocks LFI/RFI and `phar://` deserialization); never pass `LIBXML_NOENT` to XML loaders.
3. **Auth, Mass Assignment & Type Juggling (CWE-862/639/915/697)**: enforce Laravel Policies/Gates or Symfony Voters with ownership checks; never use `$guarded = []` or `Model::create($request->all())` (use `$request->validated()`); compare hashes/tokens/signatures with `hash_equals()` and strict `===`, never loose `==`.
4. **XSS, Crypto & TLS (CWE-79/295/328/338)**: avoid Blade `{!! !!}` and Twig `|raw` on untrusted data; use `password_hash`/`password_verify` and `random_bytes()` (never `md5`/`sha1`/`mt_rand`); never set `CURLOPT_SSL_VERIFYPEER => false` or `verify => false`.

## Review rules
- **File Uploads (CWE-434)**: verify MIME type via `finfo`, enforce size limits, generate random filenames, and store outside `public/` webroot.
- **CSRF, Sessions & Config**: keep `VerifyCsrfToken` active on web routes; flag `APP_DEBUG=true` or `ini_set('display_errors', '1')` in production; validate `redirect($request->input(...))` against open redirects.
