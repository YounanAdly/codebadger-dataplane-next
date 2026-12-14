---
description: "Rust security rules covering unsafe blocks, FFI boundaries, SQL/command injection, TLS, crypto, and supply chain."
applyTo: "**/*.rs,**/Cargo.toml"
---

# Rust Security Review Rules

Apply on all Rust services, libraries, CLI tools, WebAssembly modules, and FFI crates.

1. **`unsafe` & Memory/FFI Invariants (`CWE-119`, `CWE-787`, `CWE-416`)**:
   - Every `unsafe` block (`std::mem::transmute`, `slice::from_raw_parts`, `get_unchecked`, `set_len`, raw pointer dereference) MUST carry an adjacent `// SAFETY:` comment proving alignment, non-nullness, bounds, initialization, and aliasing invariants.
   - Validate all foreign lengths, pointers, and UTF-8/NUL invariants at FFI boundaries before creating Rust slices or strings.
2. **Injection Prevention (`CWE-89`, `CWE-78`)**:
   - Never construct SQL strings with `format!(...)` — use compile-time checked `sqlx::query!`, `.bind()`, Diesel DSL, or `rusqlite` `params![]`.
   - Pass arguments individually via `std::process::Command::new("bin").arg(a)` rather than invoking `sh -c` with formatted strings.
3. **TLS, Cryptography & Randomness (`CWE-295`, `CWE-327`, `CWE-338`)**:
   - Never ship `danger_accept_invalid_certs(true)` or `danger_accept_invalid_hostnames(true)` in `reqwest`/`rustls`.
   - Use `OsRng`/`rand::rngs::OsRng` (never `SmallRng`/`StdRng::seed_from_u64`) for cryptographic tokens/keys, `argon2` for passwords, and `subtle::ConstantTimeEq` for HMAC/secret comparison.
4. **DoS & Panic Safety at Trust Boundaries (`CWE-400`, `CWE-755`)**:
   - Avoid `unwrap()`, `expect()`, unchecked indexing (`slice[i]`), or unbounded allocation (`Vec::with_capacity(user_len)`) on untrusted network/request data; bound request body sizes and JSON/protobuf nesting depth.
5. **Supply Chain (`CWE-1104`, `CWE-494`)**:
   - Do not use wildcard `*` versions or plaintext `http://` git dependencies in `Cargo.toml`; commit `Cargo.lock` for binaries and audit `build.rs` scripts.
