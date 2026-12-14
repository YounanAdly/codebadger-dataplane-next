---
description: "React Native security rules aligned with OWASP MASVS v2.1: secure storage, WebView, deep links, bundle secrets, and TLS."
applyTo: "**/App.{tsx,jsx,ts,js},**/*.{ios,android}.{tsx,jsx,ts,js},**/app.json"
---

# React Native Security Review Rules

Apply on React Native applications, Expo projects, native bridge bindings, and mobile configs.

1. **Client Bundle Secrets (`CWE-798`, `MASVS-STORAGE`)**:
   - Never embed API secrets, signing keys, service-role tokens, or admin credentials in JavaScript bundles or `app.json` `extra` fields — JS bundles are trivially decompiled from IPA/APK archives.
2. **Secure Credential Storage (`CWE-312`, `CWE-922`, `MASVS-STORAGE-1`)**:
   - Never persist auth tokens, refresh tokens, passwords, or PII in unencrypted `AsyncStorage` or `MMKV` without encryption. Use `react-native-keychain` or `expo-secure-store` backed by iOS Keychain (`WHEN_UNLOCKED_THIS_DEVICE_ONLY`) and Android Keystore.
3. **WebView & XSS Hardening (`CWE-79`, `CWE-749`, `MASVS-PLATFORM-2`)**:
   - Restrict `react-native-webview` `originWhitelist` to explicit trusted `https://` origins (never `['*']`), disable `allowFileAccess` / `allowUniversalAccessFromFileURLs`, and validate `onMessage` event origins and JSON payloads.
   - Never render untrusted HTML without sanitization (`DOMPurify`).
4. **Deep Links & Universal Links (`CWE-939`, `CWE-601`, `MASVS-PLATFORM-1`)**:
   - Validate all incoming `Linking` URL schemes, hostnames, paths, and query parameters before navigating or calling APIs. Never execute sensitive actions solely from an unverified deep link.
5. **Network & Native Bridge Security (`CWE-295`, `CWE-319`, `MASVS-NETWORK-1`)**:
   - Enforce HTTPS/TLS 1.2+ (no `NSAllowsArbitraryLoads` or `usesCleartextTraffic="true"` in release builds), disable debug logging of tokens in release builds, and validate all parameters passed to custom NativeModules/TurboModules.
