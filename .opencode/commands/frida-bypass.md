---
description: Generate targeted Frida bypass scripts from code analysis
---

Generate targeted Frida bypass scripts based on actual code analysis of the decompiled app.

Arguments: $ARGUMENTS
Expected format: <protection-type> [decompiled-source-directory]
Protection types: ssl-pinning, root-detection, anti-debug, anti-hook, integrity-check, biometric, all

CRITICAL: Never generate generic/template bypass scripts. Every hook MUST reference actual classes and methods found in the decompiled code.
CRITICAL: This command is on-demand only. Do not generate Frida artifacts unless the user explicitly requested a bypass or dynamic instrumentation.

Steps:
1. If no source directory is provided, find the most recent `scan-*` directory's jadx output
2. Read `android-pt/references/bypass-techniques.md` for bypass strategies
3. Read `android-pt/references/dynamic-analysis.md` for Frida 17.x scripting patterns
4. Read `android-pt/references/protection-detection.md` for detection signatures
5. Use `analysis-queue.json`, `attack-chains.json`, `frida-targets.json`, and `protection-map.json` to select a concrete behavior to verify; all listed classes/methods are static hints
6. Based on the requested protection type, search the decompiled source for:
   - **root-detection**: RootBeer, Play Integrity, custom root checks (su binary, magisk, build tags)
   - **ssl-pinning**: OkHttp CertificatePinner, verified custom pinning logic, network_security_config.xml pin sets. Do not treat a custom TrustManager as pinning until source review rules out permissive trust.
   - **anti-debug**: isDebuggerConnected, Debug.waitingForDebugger, ptrace checks
   - **anti-hook**: Frida detection (frida-server, frida-agent), Xposed detection
   - **integrity-check**: signature verification, APK checksum, dex file integrity
   - **biometric**: BiometricPrompt, FingerprintManager, CryptoObject usage
7. Read the implementation and its callers thoroughly. Check the exact runtime class, method, return type, overload, class loader, and whether server-side checks affect impact
8. Generate an observation-only script first with `python3 android-pt/scripts/lib/frida_observe.py --source <file> --class <class> --method <method> --output <script.js>`; add exact `--arg-type` values for overloads. If source anchoring fails, resolve the target manually before continuing
9. In an authorized Frida session, inspect `hook-events.json`. `ready` proves installation; `hit` proves invocation. Neither proves a vulnerability
10. If modification is needed, generate a separate targeted Frida script that:
   - Hooks the specific methods found in the code (exact class names, method signatures)
   - Includes console.log for verification
   - Has error handling for class-not-found
   - Uses Java.perform() and proper Frida 17.x patterns
11. Provide the exact `frida` command to run the script against the target app
12. Compare behavior before and after modification and preserve evidence of the security decision and impact. Do not treat a log line alone as proof of bypass
