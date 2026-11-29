---
description: Map the app's security and anti-analysis mechanisms (Phase 2)
---

Build the Phase 2 protection map: identify every security and anti-analysis mechanism the
app implements, before attempting any bypass.

Target directory: $ARGUMENTS

Steps:
1. If no directory is given in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/` path
2. Run: `bash android-pt/scripts/protection-map.sh <directory> --output <scan-dir>`
3. Read `android-pt/references/protection-detection.md` for the identification patterns
4. Review each entry against the source it cites, because the map reports indicators and not conclusions:
   - `SSL Pinning / Identity Pinning` is a verified pinning indicator (CertificatePinner, TrustKit, an XML pin set)
   - `Custom TLS Trust Handling (Review Required)` is **not** pinning until you have read the implementation. A custom TrustManager may enforce pinning or may accept everything; decide which by reading it
   - Root, emulator, anti-debug and anti-Frida entries say that checks exist, not how well they are wired. Determine whether a check gates app startup, gates authentication, or only reports telemetry
   - `Play Integrity` is server-backed: note which verdict level the app requires
5. Cross-check against `vuln-scan.sh` output: the manifest audit reports the Network Security Config contents, which decides whether traffic interception needs a pinning bypass at all
6. Produce the Phase 2 output: a protection map with implementation details and code locations, and a note on bypass difficulty per mechanism

Do not generate bypass scripts here. Bypass generation is Phase 4 and starts only when the
user explicitly asks for dynamic work.
