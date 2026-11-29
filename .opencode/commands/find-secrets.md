---
description: Scan for hardcoded secrets, API keys and embedded key material
---

Scan decompiled source code for hardcoded secrets, API keys, credentials and embedded key
material. Weak crypto algorithm choices and manifest flags are reported by `vuln-scan.sh`
under their own MASVS controls and are deliberately not duplicated here.

Target directory: $ARGUMENTS

Steps:
1. Ensure PATH: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH"`
2. If no directory is provided in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/jadx-output/` path so both sources and resources are covered
3. Run: `bash android-pt/scripts/find-secrets.sh <directory> --output <findings-dir>`
4. Analyze results - distinguish between:
   - **High-signal candidates**: Structurally valid key formats, apparent hardcoded passwords, private keys
   - **Embedded key material**: zero-filled or literal byte arrays used as a key or IV
   - **False positives**: Framework/library code, non-sensitive matches
5. Independently re-open the cited code/resource and use `triage-finding.sh` before calling any candidate confirmed
6. For each validated secret, suggest specific remediation (Android Keystore, server-side storage, environment variables)
7. Check if any secrets are in the app's own package vs third-party libraries

If no directory is given and no scan-* directory exists, ask the user.
