---
description: Run a full automated static security scan on an Android APK
---

Run a full automated static security scan on an Android APK.

APK path: $ARGUMENTS

Steps:
1. First ensure PATH includes tools: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH"`
2. Run the full scan: `bash android-pt/scripts/full-scan.sh --deobf $ARGUMENTS`
3. If dependencies are missing, re-run with `--install-deps` flag added
4. After the scan completes, read `analysis-queue.json`, `attack-chains.json`, and `assessment-report.md` in the scan output directory
5. Read the individual finding files in the `findings/` subdirectory
6. Treat every generated record as a candidate, including scanner-authored `CONFIRMED` metadata
7. Re-derive each candidate from the referenced source, test the contrary explanation, and record supported decisions with `triage-finding.sh`
8. Regenerate the report after triage and present validated findings by severity; keep unresolved candidates separate
9. Review the protection map, distinguishing verified pinning from custom TLS review surfaces, and highlight anti-Frida / anti-hooking / anti-debug / integrity mechanisms
10. Trace any proposed chain from entry point to sensitive action; present it as a hypothesis until all links and impact are verified. Also inspect high-impact paths missing from scanner rules (auth decisions, token lifecycle, exported components, backend trust boundaries)
11. Suggest next steps for Phase 2 (protection mechanism analysis) and Phase 3 (dynamic analysis)
12. Do **not** generate Frida scripts automatically; only propose `frida-bypass` if the user explicitly requests it

If no APK path is provided in $ARGUMENTS, ask the user for the APK file path before proceeding.
