---
description: Discover Frida hook target candidates without generating bypass scripts
---

Discover Frida hook target candidates from decompiled Android code without generating bypass scripts.

Arguments: $ARGUMENTS
Expected format: <decompiled-source-directory> [--app-package com.example.app] [--output dir]

CRITICAL: This command is static discovery only. Do not generate Frida bypass scripts or runtime artifacts.
CRITICAL: Any later bypass script must be based on reviewed classes/methods from the target app, not generic templates.

Steps:
1. If no source directory is provided, find the most recent `scan-*` directory's decompiled output.
2. Run `bash android-pt/scripts/frida-targets.sh <dir> --output <scan-dir-or-current-dir> [--app-package pkg]`.
3. Review `frida-targets.md` and `frida-targets.json`, especially source-linked `hook_sites`. Their method names are hints, not verified overload signatures.
4. Prioritize targets that correlate with existing `protection-map.json` entries.
5. Summarize candidate categories: TLS trust/pinning, root detection, Play Integrity, anti-debug, anti-Frida, integrity checks, biometric, WebView, crypto. Do not infer pinning from generic trust-management code.
6. Recommend next manual review steps. Do not write Frida code unless the user explicitly asks for a bypass.
