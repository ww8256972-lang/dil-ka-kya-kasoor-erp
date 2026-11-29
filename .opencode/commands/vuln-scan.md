---
description: Run automated vulnerability scanner on decompiled app code
---

Run the automated vulnerability scanner on decompiled Android app source code.

Arguments: $ARGUMENTS

Steps:
1. Ensure PATH: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH"`
2. If no directory is provided in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/` path
3. Run: `bash android-pt/scripts/vuln-scan.sh <directory> --output <findings-dir>`
4. After the scan, manually verify each finding by reading the actual source code:
   - Filter out framework/library false positives (androidx.*, android.support.*, com.google.*)
   - Focus on code in the app's own package
   - Verify that pattern matches represent actual vulnerabilities, not safe usage
   - Manifest and Network Security Config findings are not pattern matches: they come
     from a parsed audit, so verify the structural claim instead (is the component
     reachable, does the permission guarding it actually isolate anything, does the
     referenced config apply to the release build) rather than looking for a false
     positive in a library
5. Record independently supported validation decisions with `triage-finding.sh`; do not promote scanner certainty directly
6. For each validated finding, provide:
   - Exact code location and snippet
   - Realistic attack scenario
   - Severity justification
   - Specific remediation with code examples
7. Map findings to OWASP MASVS v2.1.0 controls

If no directory is given and no scan-* directory exists, ask the user.
