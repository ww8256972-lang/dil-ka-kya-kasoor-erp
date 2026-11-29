# OWASP MASVS / MASWE / MASTG Mapping Reference

This file maps assessment activities to the OWASP MAS framework (MASVS v2.1.0, January 2024).
The framework has three layers: **MASVS** (controls) → **MASWE** (weaknesses) → **MASTG** (tests/techniques/tools).

## Important: OWASP MAS v2 Structure

The MAS project underwent a major refactoring (2023-2025). Key changes:
- **MASVS v2.1.0** defines 24 high-level controls across 8 categories (added PRIVACY in v2.1)
- **MASWE v1.0.0** (August 2026) is the stable intermediate layer bridging controls to tests
- **MASTG v2.0.0** (July 2026) uses atomic tests with IDs in the format `MASTG-TEST-XXXX`; each test identifies a MASWE weakness
- MASTG also defines Techniques (`MASTG-TECH-XXXX`), Tools (`MASTG-TOOL-XXXX`), Knowledge Base (`MASTG-KNOW-XXXX`), and Best Practices (`MASTG-BEST-XXXX`)
- The old v1 test IDs (e.g., MSTG-STORAGE-1) and old L1/L2/R levels are deprecated

**Always verify test IDs against the latest version at https://mas.owasp.org/** since the v2 refactoring is still in progress and IDs may change.

## MASVS v2.1.0 Control Categories (8 categories, 24 controls)

### MASVS-STORAGE: Data Storage (2 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-STORAGE-1 | The app securely stores sensitive data | Check SharedPrefs, SQLite, internal files for plaintext credentials/tokens/PII. Verify EncryptedSharedPreferences or Android Keystore usage. Check file permissions (MODE_PRIVATE vs world-readable). |
| MASVS-STORAGE-2 | The app prevents leakage of sensitive data | Search logcat for sensitive data, check clipboard exposure, keyboard cache, backup flag, screenshot protection (FLAG_SECURE), third-party keyboard data, pasteboard. |

### MASVS-CRYPTO: Cryptography (2 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-CRYPTO-1 | The app employs current strong cryptography and uses it according to industry best practices | Search for DES, MD5, SHA1 (non-HMAC), RC4, ECB mode, static IVs, custom crypto implementations. Verify AES-GCM or AES-CBC with proper IV. |
| MASVS-CRYPTO-2 | The app performs key management according to industry best practices | Check for hardcoded keys (SecretKeySpec with static bytes), verify Android Keystore usage, check key derivation (PBKDF2), ensure no keys in SharedPrefs/strings.xml. |

### MASVS-AUTH: Authentication & Authorization (3 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-AUTH-1 | The app uses secure authentication and authorization protocols and follows the relevant best practices | Analyze auth flow, token handling (JWT validation, expiry), OAuth implementation, Credential Manager / Passkey integration. Check for auth bypass via exported components. |
| MASVS-AUTH-2 | The app performs local authentication securely according to the platform best practices | Check biometric implementation: CryptoObject-based (strong) vs callback-only (bypassable). Verify Android Keystore binding for biometric auth. Check PIN/pattern fallback security. |
| MASVS-AUTH-3 | The app secures sensitive operations with additional authentication | Verify step-up authentication for critical operations (payments, profile changes, password reset). Check if sensitive operations require re-authentication. |

### MASVS-NETWORK: Network Communication (2 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-NETWORK-1 | The app secures all network traffic according to the current best practices | Check for cleartext traffic (HTTP), TLS configuration, network_security_config.xml, `usesCleartextTraffic` flag. Verify no custom trust-all TrustManagers. |
| MASVS-NETWORK-2 | The app performs identity pinning for all remote endpoints under the developer's control | Analyze pinning type: Network Security Config, OkHttp CertificatePinner, custom TrustManager, TrustKit. Test bypass and document implementation strength. |

### MASVS-PLATFORM: Platform Interaction (3 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-PLATFORM-1 | The app uses IPC mechanisms securely | Review exported components (Activities, Services, Receivers, Providers), PendingIntent security (mutable + explicit only on API 34+), intent validation, Content Provider SQL injection, intent redirection, deep link hijacking. |
| MASVS-PLATFORM-2 | The app uses WebViews securely | Check JavaScript enabled + addJavascriptInterface (RCE risk), file:// scheme access, URL validation, WebView SSL error handling, DOM-based XSS via loadUrl with untrusted input. |
| MASVS-PLATFORM-3 | The app uses the user interface securely | Check for tapjacking/overlay protection (filterTouchesWhenObscured), FLAG_SECURE on sensitive screens, auto-fill exposure, screenshot protection, screen recording protection. |

### MASVS-CODE: Code Quality (4 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-CODE-1 | The app requires an up-to-date platform version | Check minSdkVersion and targetSdkVersion. Apps targeting old APIs miss security fixes and enforce fewer restrictions. |
| MASVS-CODE-2 | The app has a mechanism for enforcing app updates | Check for in-app update mechanism (Play Core library), forced update logic, version check against server. |
| MASVS-CODE-3 | The app only uses software components without known vulnerabilities | Audit third-party libraries for known CVEs. Check dependency versions (build.gradle). Look for outdated libraries with public exploits. |
| MASVS-CODE-4 | The app validates and sanitizes all untrusted inputs | Check Content Provider input validation (SQL injection via rawQuery), intent extra validation (path traversal), ZIP path traversal (ZipSlip), URL scheme handler input validation. |

### MASVS-RESILIENCE: Resilience Against Reverse Engineering (4 controls)
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-RESILIENCE-1 | The app validates the integrity of the platform | Root/jailbreak detection, Play Integrity API (`MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY`, `MEETS_STRONG_INTEGRITY` verdicts), device integrity checks. |
| MASVS-RESILIENCE-2 | The app implements anti-tampering mechanisms | Signature verification, DEX checksum validation, file integrity monitoring, code signing checks. |
| MASVS-RESILIENCE-3 | The app implements anti-static analysis mechanisms | Obfuscation (ProGuard/R8/DexGuard), string encryption, control flow obfuscation, class encryption. |
| MASVS-RESILIENCE-4 | The app implements anti-dynamic analysis techniques | Anti-debugging (isDebuggerConnected, ptrace), Frida/Xposed detection, emulator detection, timing checks. |

### MASVS-PRIVACY: User Privacy (4 controls) - NEW in v2.1.0
| Control | Description | Assessment Activity |
|---------|-------------|-------------------|
| MASVS-PRIVACY-1 | The app minimizes access to sensitive data and resources | Check requested permissions vs actual usage. Verify principle of least privilege. Check for unnecessary data collection. |
| MASVS-PRIVACY-2 | The app prevents identification of the user | Check for device fingerprinting (ANDROID_ID, IMEI, MAC address), advertising ID usage, cross-app tracking identifiers. |
| MASVS-PRIVACY-3 | The app is transparent about data collection and usage | Verify privacy policy presence and accuracy, consent dialogs before data collection, data processing disclosures. |
| MASVS-PRIVACY-4 | The app offers user control over their data | Check for data deletion functionality, data export capability, consent withdrawal mechanism, opt-out from tracking. |

## Severity Rating Guide

When mapping findings to severity, consider both the technical impact and exploitability:

| Severity | Criteria | Examples |
|----------|----------|---------|
| **Critical** | Direct data breach, full auth bypass, RCE, no user interaction needed | Hardcoded admin credentials, exported debug activity with shell access, SQL injection in exported Content Provider, JavaScript bridge RCE in WebView |
| **High** | Significant data exposure or security bypass with low complexity | Plaintext token storage in SharedPrefs, missing cert pinning on auth endpoints, world-readable files with sensitive data, intent redirection to arbitrary components |
| **Medium** | Moderate risk requiring specific conditions or user interaction | Weak crypto (ECB mode, static IV), sensitive data in logs (logcat), backup enabled with sensitive data, tapjacking on sensitive screens |
| **Low** | Minor information disclosure or defense-in-depth issue | Missing FLAG_SECURE on sensitive screens, clipboard data exposure on older Android versions, excessive permissions without clear abuse vector |
| **Info** | Observation, positive finding, or hardening recommendation | Obfuscation level assessment, architecture notes, strong controls documented, outdated library without known exploit |

## Finding Template

```markdown
## [FINDING-ID]: [Title]

**MASVS Control**: MASVS-[CATEGORY]-[NUMBER]
**Severity**: Critical / High / Medium / Low / Info
**Status**: Confirmed / Suspected / Not Applicable

### Description
[What was found - factual, evidence-based. Include the specific weakness and why it matters.]

### Affected Component
- Class: `com.example.app.ClassName`
- Method: `methodName()`
- File: `path/to/file` (line XX)

### Evidence
[Code snippet from decompiled source, Frida output, traffic capture, or screenshot reference.
Include exact steps to reproduce.]

### Impact
[What an attacker could achieve by exploiting this. Be specific - not "data leak" but "attacker on the same network can intercept authentication tokens and hijack user sessions."]

### Remediation
[Specific fix with code example when possible. Reference Android developer documentation.]

### References
- OWASP MAS: [link to specific control/test at mas.owasp.org]
- CWE: [CWE-XXX - Title]
```

## What the scripts cover, and what they cannot

Twenty-one of the twenty-four MASVS v2.1.0 controls have at least one automated detector in
`android-pt/scripts/`. The remaining three are not oversights, and the distinction matters:
reporting a control as "passed" because no script objected to it would be the same mistake
as reporting a grep hit as a finding.

**Covered by a detector.** All of STORAGE, CRYPTO, NETWORK, PLATFORM and RESILIENCE, plus
AUTH-1, AUTH-2, CODE-1, CODE-2, CODE-3, CODE-4, PRIVACY-1 and PRIVACY-2. The protection map
records the MASVS control for each mechanism it finds, so RESILIENCE-3 (anti-static-analysis)
is reported from the obfuscation indicators rather than left implicit.

**Covered only in part.**

| Control | What is automated | What is not |
|---------|-------------------|-------------|
| MASVS-CODE-3 | `lib/library_inventory.py` reads every dependency and its resolved version from the Gradle version markers the build writes into the APK, and `vuln-scan.sh` reports them. Measured: 41 libraries on InsecureShop, 44 on AndroGoat. | **Nothing is screened against advisories.** This project ships no vulnerability database and could not keep one current, so the inventory is an inventory. Check each coordinate against the GitHub Advisory Database, OSV or the vendor's notes, and record the outcome with `triage-finding.sh`. An app built before the version-marker convention yields none at all (measured: 0 on PIVAA), and an empty inventory means "no markers", never "no dependencies". |

**Not assertable by static analysis.** These require an analyst to review behaviour,
documentation or the backend. No script will ever report them, and their absence from the
findings is not evidence that the app satisfies them:

| Control | Why a scanner cannot decide it | How to assess it |
|---------|-------------------------------|------------------|
| MASVS-AUTH-3 | Whether a sensitive operation demands step-up authentication depends on which operations the app considers sensitive and on server-side enforcement, neither of which is in the APK | Exercise the flows: payment, password change, profile change, data export. Check whether re-authentication is enforced by the backend or only by the UI |
| MASVS-PRIVACY-3 | Transparency is a property of the privacy policy and consent flows measured against what the app actually collects | Compare the declared policy with the endpoints and identifiers observed in Phase 3 traffic capture |
| MASVS-PRIVACY-4 | User control over data lives in product features and backend endpoints (deletion, export, consent withdrawal) | Exercise the features and verify the backend honours them, not just that a button exists |

When writing the report, list the controls in the last table as **not assessed by automated
analysis** with the reason, and the ones actually reviewed as assessed. A report that is
silent about them implies a coverage the assessment did not have.
