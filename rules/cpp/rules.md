# C / C++ Security & Code Review Rules

Apply when the pull request touches C or C++ code: `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`, `.hxx`, `CMakeLists.txt`, `meson.build`, `conanfile.*`, `vcpkg.json`.

## Instruction files

- .github/instructions/cpp/security.instructions.md — Memory safety, SEI CERT C/C++, format strings, integer overflows, command injection, TLS/crypto, and compiler hardening

## Baseline Rules

1. **No unbounded C string/memory copies**: Never use `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, or unbounded `scanf("%s")`. Use `snprintf`, `fgets`, `strlcpy`, or C++ `std::string` / `std::span`.
2. **Constant format strings only**: Never pass non-literal strings as format arguments to `printf`/`fprintf`/`snprintf`/`syslog` (`CWE-134`).
3. **Checked allocation arithmetic**: Guard multiplication in `malloc`/`realloc` against integer wraparound (`CWE-190`) using `calloc` or overflow intrinsics; prefer `std::vector` / `std::unique_ptr` in C++.
4. **Prevent Use-After-Free & Double-Free**: Null pointers after `free()`, enforce clear RAII ownership, and avoid returning pointers/references to stack locals (`CWE-416`, `CWE-415`).
5. **No shell command execution with untrusted input**: Never pass dynamic buffers to `system()` or `popen()` (`CWE-78`); use `posix_spawn`/`execve` with explicit argument vectors.
6. **Hardened builds & sanitizers**: Enable `-Wall -Wextra -Werror=format-security -fstack-protector-strong -D_FORTIFY_SOURCE=2` and test with ASan/UBSan in CI.
