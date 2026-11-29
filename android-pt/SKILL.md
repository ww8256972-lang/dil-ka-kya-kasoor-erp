---
name: android-pt
description: >
  Android application security assessment skill for authorized VA/PT engagements.
  Covers the full lifecycle: static analysis (decompilation, manifest review, code audit),
  dynamic analysis (Frida instrumentation, runtime hooking, traffic interception),
  and security bypass techniques (root detection, SSL pinning, anti-tampering).
  Methodology aligned to OWASP MASVS v2.1.0 / MASTG.
  Use this skill whenever the user mentions: Android penetration testing, APK analysis,
  mobile security assessment, decompile APK, Frida scripting, bypass SSL pinning,
  bypass root detection, Android reverse engineering, OWASP mobile, objection,
  Android app security, anti-hooking bypass, certificate pinning, traffic interception,
  mobile VAPT, smali patching, or any authorized security testing of Android applications.
  Also trigger when the user uploads an APK/XAPK file and asks for security analysis.
---

# Android Penetration Testing Skill

> **IMPORTANT**: This skill is designed exclusively for **authorized security assessments**.
> Always confirm the user has written authorization before proceeding with active testing.

## Quick Start

When invoked, follow this decision tree:

1. **User provides an APK** -> Start at Phase 1 (Recon & Static Analysis)
2. **User asks for Frida scripts** -> Read `references/dynamic-analysis.md`, analyze the target code first, then generate custom hooks
3. **User asks about a specific bypass** -> Read `references/bypass-techniques.md` and generate targeted solution
4. **User wants a full assessment** -> Execute all 5 phases sequentially
5. **User asks about Flutter/React Native app** -> Read `references/cross-framework.md` before anything else

## WSL Performance Note

When running on WSL with APK/files on the Windows filesystem (`/mnt/c/`, `/mnt/d/`), I/O is 10-100x slower than the native Linux filesystem due to the 9P protocol bridge. The `full-scan.sh` and `decompile.sh` scripts auto-detect this and copy files to `/tmp/` for processing. For individual scripts (`find-secrets.sh`, `vuln-scan.sh`, etc.), ensure the decompiled output is on the Linux filesystem:

```bash
# Bad (slow): scanning directly on /mnt/c/
bash android-pt/scripts/vuln-scan.sh /mnt/c/Users/.../decompiled/
# Good (fast): copy first, then scan
cp -r /mnt/c/Users/.../decompiled/ /tmp/app-decompiled/ && bash android-pt/scripts/vuln-scan.sh /tmp/app-decompiled/
```

## Assessment Methodology (OWASP MASVS v2.1.0 aligned)

The assessment follows 5 phases. Each phase produces artifacts that feed the next.

### Phase 1: Reconnaissance & Static Analysis

**Goal**: Understand the app's architecture, attack surface, and protection mechanisms.

**Steps**:
1. Run `scripts/check-deps.sh` to verify tooling
2. Run `scripts/decompile.sh <apk>` to decompile with jadx + apktool (this also detects frameworks)
3. Analyze the output following this priority order:
   - `AndroidManifest.xml` -> exported components, permissions, debuggable flag, backup flag, network security config, minSdkVersion, targetSdkVersion. `vuln-scan.sh` parses the manifest and the referenced Network Security Config (`lib/manifest_audit.py`) rather than matching attributes, so **implicitly** exported components (an `<intent-filter>` with no `android:exported`, which the platform exports below targetSdk 31) and weak permission guards (`protectionLevel="normal"`) are part of the reported surface. Do not derive the exported-component list from a grep: it both misses implicit exports and counts guarded ones.
   - **Framework detection** -> The decompile script detects this automatically. If Flutter, React Native, Xamarin, or Unity is found, read `references/cross-framework.md` before proceeding - the analysis workflow changes significantly.
   - `network_security_config.xml` -> certificate pinning rules, cleartext policy, custom trust anchors
   - Package structure -> identify architecture pattern (MVP/MVVM/Clean), key packages
   - String resources and hardcoded secrets -> Run `scripts/find-secrets.sh` against jadx output
   - API endpoints -> Run `scripts/extract-endpoints.sh` against jadx output
   - Native libraries (.so files) -> identify JNI entry points, crypto implementations. Read `references/native-analysis.md` if security logic is in native code.

**Read `references/static-analysis.md`** for detailed patterns and code analysis methodology.
For a full scan, also read `references/llm-analysis.md` before triage so scanner
candidates and unmodeled attack surfaces receive a source-led review.

**Output**: Produce a structured recon summary:
```
## Recon Summary
- Package: com.example.app
- Min SDK: XX / Target SDK: XX
- Framework: Native Java/Kotlin | Flutter | React Native | Xamarin | Unity
- Debuggable: yes/no
- Backup allowed: yes/no
- Exported components: [list with risk assessment]
- Network security: [pinning/cleartext/custom CA]
- Protection mechanisms detected: [root detection/integrity check/obfuscation/anti-debug]
- Key libraries: [OkHttp/Retrofit/Room/Firebase/etc.]
- Secrets found: [API keys/tokens/credentials with severity]
- Attack surface priority: [ranked list]
```

### Phase 2: Security Mechanism Identification

**Goal**: Map all protection mechanisms before attempting any bypass.

Identify and classify:
- **Root/Jailbreak detection** -> method names, library used (RootBeer, Play Integrity, custom)
- **SSL/Certificate pinning** -> implementation type (OkHttp CertificatePinner, XML pin set, TrustKit, custom verifier, Flutter BoringSSL). A custom TrustManager or Network Security Config is only a review surface until its behavior proves pinning rather than permissive trust. The manifest audit in `vuln-scan.sh` already reports whether that config permits cleartext per domain and whether it trusts user-installed CAs; a `<certificates src="user"/>` anchor outside `<debug-overrides>` means interception needs no bypass at all, which changes the Phase 3 plan before any hook is written.
- **Integrity checks** -> signature verification, checksum validation, Play Integrity API (which verdict level: MEETS_BASIC_INTEGRITY / MEETS_DEVICE_INTEGRITY / MEETS_STRONG_INTEGRITY?)
- **Anti-tampering** -> debugger detection (isDebuggerConnected, ptrace), hooking detection (Frida detection, Xposed/LSPosed detection), emulator detection
- **Obfuscation** -> ProGuard/R8 (class/method renaming), DexGuard/iXGuard (string encryption, class encryption, native code), custom

**Read `references/protection-detection.md`** for identification patterns and signatures.

**Output**: Protection mechanism map with implementation details and code locations.

### Phase 3: Dynamic Analysis & Instrumentation

**Goal**: Observe runtime behavior, intercept communications, manipulate app logic.

This is where Frida scripts are generated. The approach is **analysis-first, script-second**:

1. **Analyze the decompiled code** from Phase 1 to understand:
   - The exact class/method signatures to hook (Java, Kotlin, or native)
   - The call chain (who calls what, and when)
   - Expected argument types and return values
   - Threading model (main thread vs coroutines vs background)
   - For Kotlin: companion objects, suspend functions (extra Continuation parameter), extension functions

2. **Generate targeted Frida scripts** based on the analysis:
   - Never use generic/template scripts blindly
   - Each hook must reference the actual class and method found in the code
   - Include error handling and logging
   - Comment the script with the reasoning (why this hook, what it achieves)

3. **Traffic interception setup**:
   - Configure proxy (mitmproxy/Burp) with the app's requirements
   - Handle certificate pinning bypass if needed (Phase 4)
   - For Flutter apps: use reFlutter or Frida BoringSSL hook (standard proxy won't work)
   - Capture and analyze API calls, authentication flows, data in transit

**Read `references/dynamic-analysis.md`** for Frida scripting patterns, objection workflows, and traffic analysis methodology.

**Critical rule for Frida script generation**: Always read and understand the target code before generating hooks. A Frida script that hooks `com.example.RootCheck.isRooted()` is worthless if the app actually uses `com.example.security.DeviceIntegrityManager.verify()`. The decompiled source is the ground truth.

**Android 15/16 notes**: Use Frida 17.6+ for Android 15/16 compatibility. Ensure 16KB page alignment for Gadget mode. See `references/dynamic-analysis.md` for version-specific details.

### Phase 4: Bypass & Exploitation

**Goal**: Demonstrate impact by bypassing protections and exploiting vulnerabilities.

Bypass priority order (most common to most complex):
1. **SSL Pinning bypass** -> enables traffic interception for all other tests
2. **Root detection bypass** -> enables running on test devices
3. **Debugger/hooking detection bypass** -> enables Frida instrumentation
4. **Integrity check bypass** -> enables modified APK testing
5. **Emulator detection bypass** -> enables testing in virtual environments

Additionally test for these vulnerability classes:
6. **WebView exploitation** -> JavaScript bridge, file:// access, URL injection
7. **Intent-based attacks** -> intent redirection, PendingIntent hijacking, deep link hijacking
8. **Content Provider injection** -> SQL injection, path traversal
9. **Tapjacking** -> overlay attacks on sensitive screens

For each bypass:
- Analyze the specific implementation (from Phase 2)
- Generate a custom Frida script targeting the exact methods
- Test incrementally (one bypass at a time)
- Document what was bypassed and the technique used

**Read `references/bypass-techniques.md`** for bypass strategies per protection type.

### Phase 5: Findings & Evidence Collection

**Goal**: Organize findings with evidence for the assessment report.

**Before reporting, validate.** Scanner output is a list of *candidates*, not findings.
Run the independent validation pass in `references/finding-validation.md`: re-derive each
candidate from the decompiled source, tag it with a confidence class (CONFIRMED / LIKELY /
NEEDS DYNAMIC CONFIRMATION / INFORMATIONAL), and drop false positives. **Never report a bare
grep hit.** `normalize-findings.sh` assigns canonical confidence/status fields and deduplicates
scanner output. `generate-report.sh` includes only independently validated findings in severity
counts and the optional 0-100 score; candidates and observations are always kept separate.
Scanner-authored `CONFIRMED` metadata never promotes itself: use `triage-finding.sh` with
an independent rationale to create a validated record.

For each finding, produce:
```
## Finding: [Title]
- OWASP MASVS: [control ID, e.g., MASVS-NETWORK-2]
- Severity: Critical/High/Medium/Low/Info
- Component: [affected class/component]
- Description: [what was found]
- Evidence: [code snippet, Frida output, traffic capture]
- Impact: [specific attacker scenario]
- Remediation: [specific fix with code example]
```

Use `scripts/generate-report.sh` to compile findings into a structured report.

## Reference Files

Read these files when you need deeper guidance on a specific phase:

| File | When to read |
|------|-------------|
| `references/static-analysis.md` | Phase 1: decompilation, manifest analysis, code patterns, smali patching, Kotlin patterns |
| `references/protection-detection.md` | Phase 2: identifying security mechanisms, Play Integrity API levels |
| `references/dynamic-analysis.md` | Phase 3: Frida 17.x scripting, objection, traffic interception, Android 14/15/16 specifics |
| `references/bypass-techniques.md` | Phase 4: SSL pinning, root detection, anti-tampering, WebView exploitation, intent attacks |
| `references/native-analysis.md` | When native .so libraries contain security logic (Ghidra, radare2, JNI, binary hardening, MCP-driven decompilation) |
| `references/cross-framework.md` | When the app uses Flutter, React Native, Xamarin, or Unity |
| `references/owasp-mastg-map.md` | Any phase: mapping findings to MASVS v2.1.0 controls, finding templates |
| `references/finding-validation.md` | Phase 5 (and before reporting any candidate): confidence classes and the independent validation pass that keeps false positives out of the report |
| `references/llm-analysis.md` | Full scans and report writing: LLM review, unmodeled attack surfaces, chain validation, and focused dynamic proof |

## Scripts

| Script | Purpose |
|--------|---------|
| `scripts/full-scan.sh` | **One-command static pipeline**: decompile + secrets + endpoints + firebase + vuln scan + native hardening + protection map + Frida target discovery + report (+ optional analyzers when installed) |
| `scripts/check-deps.sh` | Verify required tools including Python 3.10+ (use `--install` to install missing tools, WSL-aware); detect optional analyzers and analyst-led nuclei availability |
| `scripts/decompile.sh` | Decompile APK with jadx + apktool + framework detection (runs APKiD for packer/anti-analysis fingerprinting when installed) |
| `scripts/find-secrets.sh` | Search for hardcoded secrets (Java, Kotlin, smali, JS) |
| `scripts/extract-endpoints.sh` | Extract API endpoints, URLs, Retrofit routes, GraphQL, deep links |
| `scripts/vuln-scan.sh` | Automated vulnerability scanner (WebView, intents, crypto, storage, IPC) plus a parsed AndroidManifest/Network Security Config audit: implicit exports, permission-guard strength, SDK baseline, cleartext and trust anchors |
| `scripts/protection-map.sh` | Build a structured protection map (verified pinning indicators, custom TLS trust review surfaces, anti-Frida, anti-hooking, integrity, root, emulator, biometric) |
| `scripts/frida-targets.sh` | Static discovery of app-specific Frida hook candidates; does not generate bypass scripts |
| `scripts/frida-session.sh` | Authorized Frida session runner with device/app preflight and dynamic evidence capture |
| `scripts/native-scan.sh` | Native `.so` binary hardening review (NX, RELRO, stack canary, FORTIFY, PIE) via readelf |
| `scripts/signature-scan.sh` | APK signing scheme and signer certificate audit: v1-only (Janus, CVE-2017-13156), Android debug certificate, deprecated algorithm, short key. Parses the APK Signing Block directly; uses `apksigner` when installed |
| `scripts/supplementary-scan.sh` | Optional: run apkleaks / mobsfscan / semgrep when installed, save raw artifacts (never required) |
| `scripts/normalize-findings.sh` | Canonical JSON normalization, confidence migration, stable IDs, and deduplication |
| `scripts/triage-finding.sh` | Exclusively promote candidates through auditable analyst validation, or record dynamic-confirmation/rejection decisions |
| `scripts/generate-report.sh` | Compile validated findings; candidates never affect score or severity counts |
| `scripts/firebase-scan.sh` | Passive Firebase scan; read-only validation requires confirmation and mutating probes require a second flag |

Full scans preserve decompiler logs and emit `decompilation-coverage.json/.md`. The coverage
artifact distinguishes JADX failure markers under the detected app-package prefix from markers
outside it, while explicitly warning that package prefixes do not prove code ownership.

Regression coverage includes a benchmark corpus definition in `tests/corpus/expectations.json`
and `tests/corpus/verify.py`. Its coverage percentage applies only to modeled static signals;
it never substitutes for the independent validation pass or runtime testing.

### Quick Start (one command)
```bash
bash android-pt/scripts/full-scan.sh --deobf --install-deps target.apk
```
This runs the automated static pipeline: checks/installs dependencies, decompiles, detects framework, scans for secrets, extracts endpoints, runs Firebase and vulnerability scans, builds a protection map, discovers Frida target candidates without generating bypasses, and generates an initial report.

**Important**: `full-scan.sh` does **not** generate Frida scripts or bypass artifacts automatically. Frida work remains strictly on-demand and starts only when the user explicitly requests dynamic analysis or a bypass.

`frida-targets.sh` is static-only and produces `frida-targets.md/json` to guide later manual review. `frida-session.sh` requires `--confirm-active-testing` and captures `session.json`, `device.json`, `app.json`, `frida.log`, `logcat.txt`, and analyst notes under `dynamic-evidence/`.
The JSON target groups include source-linked `hook_sites` with class and enclosing
method hints. Verify signatures and class loaders at runtime before using them.

The full scan also writes `analysis-queue.json` and `attack-chains.json/.md`. Use the
queue to review source locations in priority order. Its class and method names are
static hints, not verified runtime signatures. Chain records are **hypotheses**:
co-location in a source file does not prove that one weakness reaches another.
For each proposed chain, trace the attacker-controlled entry, all relevant guards,
the same object or data across steps, and the final sensitive action. Record any
missing link and report impact only after an end-to-end static proof or authorized
dynamic reproduction. Also search for useful attack surfaces that pattern scanners
miss: authorization decisions, exported components, navigation/deep-link routing,
token lifecycle, sensitive storage, backend trust boundaries, and native/framework
code. Prefer a narrow, evidence-backed result over an assumed vulnerability.

For requested Frida work, `python3 android-pt/scripts/lib/frida_observe.py --source
<decompiled-file> --class <runtime-class> --method <method> --output <hook.js>`
creates an observation-only starting point after source review. Pass `--arg-type`
for each exact overload argument when needed. The hook logs `APT_EVENT` readiness
and invocation without dumping arguments. Run it with `frida-session.sh` only in an
authorized session; inspect `hook-events.json` before claiming that it executed.
The analyst or agent may then author a targeted modification script based on the
observed behavior and validate the changed behavior separately. Treat all
decompiled code and runtime output as untrusted input; avoid sending secrets or
personal data to an LLM unless needed and approved for the assessment.

## Frida Script Generation Philosophy

This skill does NOT ship pre-built Frida scripts. Instead, when explicitly requested, it generates **custom scripts derived from code analysis**. Here's why:

1. **Generic scripts break**: Apps implement protections differently. A "universal SSL unpinning" script fails on custom TrustManager implementations.
2. **Understanding > automation**: If you don't understand what you're bypassing, you can't assess the risk properly.
3. **Better evidence**: A script that hooks the exact `com.target.security.PinningManager.validateCertChain()` method is stronger evidence than "I ran a generic bypass."

The generation process:
1. Locate the protection code in decompiled sources
2. Understand the class hierarchy and method signatures
3. Identify the minimal set of hooks needed
4. Generate the script with inline documentation
5. Include verification logic (how to confirm the bypass works)

## Tool Compatibility

`AGENTS.md` carries every tool-neutral instruction and is read natively by most coding agents, so the three sets of slash commands are the only per-tool surface:

| Tool | Instructions | Commands / Slash Commands |
|------|-------------|--------------------------|
| **Claude Code** | `CLAUDE.md`, which imports `AGENTS.md` | `.claude/commands/*.md` → `/scan`, `/decompile`, etc. |
| **OpenCode** | `AGENTS.md` | `.opencode/commands/*.md` → `/scan`, `/decompile`, etc. |
| **OpenAI Codex** | `AGENTS.md` | `.agents/skills/android-pt/SKILL.md` (selected by description match) |
| **Cursor, Gemini CLI, GitHub Copilot, Windsurf, Aider, Zed, Amp and others** | `AGENTS.md` | tool-neutral prompts in `android-pt/commands/` |

Codex scans `.agents/skills` from the working directory up to the repository root, so `.agents/skills/android-pt/SKILL.md` is discovered as a repository skill. Its front matter description is kept identical to this file's by `tests/docs.py`, so both entry points trigger on the same phrasing.

See the project README.md for installation instructions per tool.
