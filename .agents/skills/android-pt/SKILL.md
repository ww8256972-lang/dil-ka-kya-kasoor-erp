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

> This is the Agent Skills standard discovery entry point.
> The full skill content, references, and scripts are in the `android-pt/` directory at the project root.

Read and follow the instructions in `android-pt/SKILL.md` for the full 5-phase assessment methodology aligned to OWASP MASVS v2.1.0.

## Resources

- **Methodology**: `android-pt/SKILL.md` - Full 5-phase assessment workflow
- **References**: `android-pt/references/` - 9 detailed reference documents (including `finding-validation.md` and `llm-analysis.md` for independent validation and attack-chain review)
- **Scripts**: `android-pt/scripts/` - automation scripts (full-scan, decompile+APKiD, secrets, endpoints, vulns, native hardening, protection-map, Frida targets/session, firebase, candidate normalization/triage, supplementary analyzers, validated report with optional score/grade)
- **Commands**: `android-pt/commands/` - pre-built task prompts

## Quick Start

```bash
bash android-pt/scripts/full-scan.sh --deobf --install-deps target.apk
```

## WSL

Scripts auto-detect WSL and copy APK to `/tmp/` for ~10x faster analysis when source is on `/mnt/c/`. For individual scripts, copy decompiled output to Linux filesystem first.

## Rules

- Always confirm the user has authorization before active testing
- Generate Frida scripts based on actual code analysis, never generic templates
- Generate Frida scripts only when the user explicitly requests them
- Map all findings to OWASP MASVS v2.1.0 controls
- Use Frida 17.6+ for Android 15/16 compatibility
- SafetyNet is deprecated - use Play Integrity API references only
- Relevant pattern scanners support `--app-package` to filter results to app code only (reduces false positives)
