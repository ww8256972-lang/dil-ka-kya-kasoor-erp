---
description: Scan for Firebase misconfigurations with optional active validation
---

Scan decompiled Android app code for Firebase misconfigurations with optional active testing.

Arguments: $ARGUMENTS

Steps:
1. Ensure PATH: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH"`
2. If no directory is provided in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/` path
3. Run: `bash android-pt/scripts/firebase-scan.sh $ARGUMENTS`
   - Passive extraction is the default
   - `--confirm-active-testing` enables authorized read-only HTTP validation
   - `--allow-write-probes` additionally authorizes temporary writes/uploads/account creation and must never be inferred
   - Configuration discovery remains inside the supplied target directory (except the safe `sources`/`resources` to JADX-parent expansion)
4. After the scan, review each finding:
   - Verify open databases, permissive storage rules, or excessive anonymous-user authorization
   - Treat `google-services.json` and client API keys as identifiers/configuration unless restrictions, backend authorization, or another concrete impact proves otherwise
   - Assess whether Firebase Realtime Database or Firestore has unauthenticated read/write access
   - Evaluate Cloud Storage bucket permissions
   - Check separately for actual privileged server credentials; the scanner does not infer one from a normal client API key
5. Independently triage scanner evidence before treating it as validated; active-probe `CONFIRMED` metadata still requires a recorded analyst rationale
6. For each validated finding, provide:
   - Exact code location and configuration snippet
   - Realistic attack scenario (data exfiltration, unauthorized access, etc.)
   - Severity justification
   - Specific remediation with Firebase Security Rules examples
7. Map findings to OWASP MASVS v2.1.0 controls (MASVS-STORAGE, MASVS-NETWORK, MASVS-AUTH)

If no directory is given and no scan-* directory exists, ask the user.
