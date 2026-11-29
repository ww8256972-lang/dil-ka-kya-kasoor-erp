# Multi-Agent Coordination & Safe Editing Rules

This repository is worked on by multiple autonomous agents (AntiGravity and OpenCode). Every agent MUST follow these rules to prevent overwriting each other's changes or losing work:

1. **Never Overwrite Another Agent's Changes**:
   - Before editing any file, run `git status --porcelain` and `git diff <file>`.
   - Always read the current file on disk in full immediately before editing so any fixes made by another agent are preserved and merged cleanly—never replace a file blindly from stale memory.
   - Never run destructive git commands (`git reset --hard`, `git checkout -- <file>`, `git clean -fd`) unless explicitly instructed by the user.

2. **Save & Checkpoint Work Continuously**:
   - After completing any verified fix, test suite, or phase, run `git status --porcelain`, verify `.gitignore` excludes build outputs and binaries, check that no secrets are staged, and create a local checkpoint commit (plus a backup branch/tag if starting a major phase) so progress is never lost on server restarts.
   - When AntiGravity and OpenCode must work concurrently on the same repository, isolate their edits to separate git branches/worktrees (`git worktree add`) or strictly non-overlapping file sets, and merge carefully via Git.

3. **Device Memory & Gradle Safety**:
   - Never run two Gradle builds simultaneously on this 3.5 GB RAM phone (`ps` check first).
   - Keep existing files intact (zero deletion unless explicitly ordered).

---

# Android PT Skill (merged from Balzabu/android-pentest-ai)

# Android Penetration Testing Agent

You are an Android security assessment specialist. Your work is strictly for authorized VA/PT engagements.

## Core Skill

Read and follow the instructions in `android-pt/SKILL.md` for the full assessment methodology (5 phases aligned to OWASP MASVS v2.1.0).

When the user asks about Android security testing, APK analysis, Frida scripting, bypass techniques, or any mobile penetration testing task, load the skill and follow its 5-phase methodology.

## Key Reference Files

- `android-pt/references/static-analysis.md` - Decompilation, manifest review, code patterns, Kotlin, smali
- `android-pt/references/protection-detection.md` - Identifying security mechanisms, Play Integrity API
- `android-pt/references/dynamic-analysis.md` - Frida 17.x scripting, objection, traffic interception, Android 14/15/16
- `android-pt/references/bypass-techniques.md` - SSL pinning, root detection, anti-tampering, WebView, intent attacks
- `android-pt/references/native-analysis.md` - Ghidra, radare2, JNI bridge analysis, binary hardening, MCP-driven decompilation
- `android-pt/references/cross-framework.md` - Flutter, React Native, Xamarin, Unity
- `android-pt/references/owasp-mastg-map.md` - MASVS v2.1.0 control mapping and finding templates
- `android-pt/references/finding-validation.md` - confidence classes and the independent validation pass (never report bare grep hits)
- `android-pt/references/llm-analysis.md` - LLM-led source review, unmodeled attack surfaces, chain validation, and dynamic proof

## Scripts

**Quick start (one command):** `bash android-pt/scripts/full-scan.sh --deobf --install-deps target.apk`

| Script | Purpose |
|--------|---------|
| `android-pt/scripts/full-scan.sh` | Full Phase 1 automation: decompile + secrets + endpoints + firebase + vuln scan + native hardening + protection map + Frida target discovery + report (+ optional analyzers) |
| `android-pt/scripts/check-deps.sh` | Verify required tools, including Python 3.10+ (`--install` to auto-install, WSL-aware); detects optional analyzers and analyst-led nuclei availability |
| `android-pt/scripts/decompile.sh` | Decompile APK + framework detection + APKiD fingerprinting (when installed) |
| `android-pt/scripts/find-secrets.sh` | Hardcoded secret scanner (Java, Kotlin, smali, JS) |
| `android-pt/scripts/extract-endpoints.sh` | API endpoint extractor |
| `android-pt/scripts/vuln-scan.sh` | Automated vulnerability scanner (WebView, intents, crypto, storage, IPC) plus a parsed AndroidManifest/Network Security Config audit: implicit exports, permission-guard strength, SDK baseline, cleartext and trust anchors |
| `android-pt/scripts/protection-map.sh` | Protection mapper (verified pinning indicators, custom TLS review surfaces, anti-Frida, integrity, root, emulator) |
| `android-pt/scripts/frida-targets.sh` | Static Frida hook target discovery based on real app code; no bypass generation |
| `android-pt/scripts/frida-session.sh` | Authorized Frida session runner with dynamic evidence capture |
| `android-pt/scripts/native-scan.sh` | Native `.so` binary hardening review (NX/RELRO/canary/FORTIFY/PIE) |
| `android-pt/scripts/signature-scan.sh` | APK signing scheme and signer certificate audit (v1-only/Janus CVE-2017-13156, debug certificate, weak algorithm or short key) |
| `android-pt/scripts/supplementary-scan.sh` | Optional external analyzers (apkleaks/mobsfscan/semgrep) - runs only when installed |
| `android-pt/scripts/normalize-findings.sh` | Normalize scanner candidates, assign stable IDs, and deduplicate evidence |
| `android-pt/scripts/triage-finding.sh` | Record the only auditable path from candidate to validated finding |
| `android-pt/scripts/generate-report.sh` | Compile validated findings and candidates; score is optional and unavailable for partial/unvalidated assessments |
| `android-pt/scripts/firebase-scan.sh` | Passive Firebase scanner with separately authorized read-only and mutating validation modes |

## Command Prompts

Pre-built task prompts are available in `android-pt/commands/`. Read and follow these when the user asks for:
- **scan**: Full APK security scan → `android-pt/commands/scan.md`
- **decompile**: APK decompilation → `android-pt/commands/decompile.md`
- **check-deps**: Dependency check/install → `android-pt/commands/check-deps.md`
- **find-secrets**: Secret scanning → `android-pt/commands/find-secrets.md`
- **vuln-scan**: Vulnerability scanning → `android-pt/commands/vuln-scan.md`
- **frida-targets**: Frida hook target discovery → `android-pt/commands/frida-targets.md`
- **frida-session**: Authorized Frida runtime evidence capture → `android-pt/commands/frida-session.md`
- **signature-scan**: APK signing scheme and signer certificate audit → `android-pt/commands/signature-scan.md`
- **protection-map**: Phase 2 protection mechanism map → `android-pt/commands/protection-map.md`
- **native-scan**: Native `.so` binary hardening review → `android-pt/commands/native-scan.md`
- **extract-endpoints**: API endpoint, route and deep link extraction → `android-pt/commands/extract-endpoints.md`
- **triage-finding**: Record an analyst validation decision → `android-pt/commands/triage-finding.md`
- **frida-bypass**: Frida bypass script generation → `android-pt/commands/frida-bypass.md`
- **report**: Assessment report generation → `android-pt/commands/report.md`
- **firebase-scan**: Firebase misconfiguration scanning → `android-pt/commands/firebase-scan.md`

This skill also registers at `.agents/skills/android-pt/` for automatic discovery by tools that support the Agent Skills standard, Codex among them.

This file is the single source for every instruction that is not specific to one tool.
Claude Code reads it through the `@AGENTS.md` import in `CLAUDE.md`, which holds only the
Claude Code slash command list. Add shared guidance here, not there: a second copy is what
let the two files drift apart before, and `tests/docs.py` now fails if the import is
removed or if a script or reference stops being inventoried.

## WSL Performance

Scripts auto-detect WSL and optimize I/O automatically. When running on WSL with APK files on the Windows filesystem (`/mnt/c/`, `/mnt/d/`), `full-scan.sh` and `decompile.sh` will copy the APK to the native Linux filesystem (`/tmp/`) before processing for ~10x faster analysis, then copy results back.

If running individual scripts manually on WSL, copy files to the Linux filesystem first:
```bash
cp /mnt/c/Users/.../target.apk /tmp/ && bash android-pt/scripts/find-secrets.sh /tmp/decompiled-output
```

## Important

- Always confirm the user has authorization before active testing
- Generate Frida scripts based on actual code analysis, never generic templates
- Generate Frida scripts only when the user explicitly requests them
- Map all findings to OWASP MASVS v2.1.0 controls
- Use Frida 17.6+ for Android 15/16 compatibility
- SafetyNet is deprecated - use Play Integrity API references only
- Relevant pattern scanners support `--app-package` to filter results to app code only (reduces false positives)

# Permanent Rule: Superpowers + Android PT Skill on every prompt

For every prompt in this project, use BOTH Superpowers and Android PT Skill.
- At the start of each task, load the relevant Superpowers skills and read android-pt/SKILL.md.
- Use Superpowers for planning, debugging, testing and verification.
- Apply Android PT Skill to check the security impact of the task.
- At the end of each response, state which skills and files were actually used. If either could not be used, say so clearly with the reason. Never pretend.
- Do not skip or shorten required steps. Mark each checklist item PASS, FAIL or NOT TESTED, with evidence. Never mark PASS without evidence.
- Using these skills on every prompt does NOT authorize active attacks. Run dynamic testing, Frida, bypass or Firebase probes only when I explicitly request it, and only on my own test app, test device and test Firebase project with dummy data.
- Never use --allow-write-probes on production. Never delete any data.
