---
description: Review native .so binary hardening (NX, RELRO, canary, FORTIFY, PIE)
---

Review the binary hardening of the app's native libraries.

Target directory: $ARGUMENTS

Steps:
1. If no directory is given in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/` path
2. Run: `bash android-pt/scripts/native-scan.sh <directory> --output <findings-dir>`
3. The scan needs `readelf` from binutils. If it is missing, say so rather than reporting the libraries as hardened
4. Interpret the results per library, and distinguish the app's own code from vendored third-party libraries:
   - Missing NX, partial or absent RELRO, no stack canary and no FORTIFY are hardening gaps, not vulnerabilities. They matter when combined with a memory-safety bug, so report them as defence-in-depth findings and say so
   - A missing PIE on a modern ABI is unusual and worth a closer look
5. If any native library holds security logic (root detection, pinning, crypto, license checks), read `android-pt/references/native-analysis.md` and analyze the JNI bridge before drawing conclusions about the app's protections
6. Record decisions with `triage-finding.sh`; do not promote a hardening observation to a vulnerability without a reachable memory-safety path
