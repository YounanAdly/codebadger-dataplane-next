---
description: "C/C++ security rules aligned with SEI CERT C/C++, CWE Top 25, and memory/system hardening."
applyTo: "**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx},**/CMakeLists.txt"
---

# C / C++ Security Review Rules

Apply on all C and C++ codebases, native libraries, parsers, network daemons, and FFI extensions.

1. **Buffer Overflows (`CWE-120`, `CWE-787`, `CWE-125`, SEI CERT `STR31-C`)**:
   - Ban `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `wcscpy`, `wcscat`, and unbounded `%s` in `scanf`/`sscanf`/`fscanf`.
   - Always validate array/slice bounds (`index < len`), ensure NUL termination, and check `memcpy`/`memmove` lengths against destination capacity. Prefer `std::string`, `std::vector`, and `std::span` in C++.
2. **Format String Vulnerabilities (`CWE-134`, SEI CERT `FIO30-C`)**:
   - Never pass untrusted or dynamic variables as the format argument to `printf`, `fprintf`, `snprintf`, `syslog`, or `vprintf`. Always write `printf("%s", msg)`.
3. **Heap Lifetime & Pointer Safety (`CWE-416`, `CWE-415`, `CWE-476`, SEI CERT `MEM30-C`)**:
   - Prevent Use-After-Free, Double-Free, and NULL-pointer dereference. Check allocation results for `NULL`, set freed pointers to `NULL` when lifetimes continue, and prefer C++ RAII (`std::unique_ptr`).
4. **Integer Overflow & Signedness (`CWE-190`, `CWE-191`, `CWE-195`, SEI CERT `INT30-C`)**:
   - Guard all size calculations before `malloc`/`realloc`/`memcpy` (`__builtin_mul_overflow`, `calloc`, or `count > SIZE_MAX / elem_size`). Reject negative signed integers cast to `size_t`.
5. **OS Command & Path Safety (`CWE-78`, `CWE-22`, `CWE-377`, SEI CERT `ENV33-C`)**:
   - Never pass dynamic strings to `system()` or `popen()`. Use `posix_spawn`/`execve` with fixed binary paths and explicit `argv[]`.
   - Avoid `mktemp`/`tmpnam`; use `mkstemp` with `0600` permissions. Canonicalize and validate filesystem paths before `open`/`fopen`.
6. **Cryptography, Secrets & Hardening (`CWE-295`, `CWE-327`, `CWE-338`, `CWE-14`)**:
   - Do not use `rand()`/`srand()` for tokens or keys; use `getrandom()`/`RAND_bytes()`. Verify OpenSSL `SSL_CTX_set_verify(..., SSL_VERIFY_PEER, ...)` and hostname checks.
   - Zeroize sensitive key buffers with `explicit_bzero` / `OPENSSL_cleanse` (not plain `memset`, which compilers optimize away).
   - Flag disabling compiler hardening (`-fno-stack-protector`, `-z execstack`) in `CMakeLists.txt`.
