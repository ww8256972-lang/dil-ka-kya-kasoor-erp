---
description: Audit APK signing schemes and the signer certificate
---

Audit how the APK was signed: which signature schemes it carries, and who the signer is.
Neither is visible in decompiled output, so no other scan in the pipeline reports it.

Target APK: $ARGUMENTS

Steps:
1. If no APK is given in $ARGUMENTS, find the most recent `scan-*` directory and use the APK recorded as `target` in its `scan-summary.json`
2. Run: `bash android-pt/scripts/signature-scan.sh <apk> --output <findings-dir> --scan-dir <scan-dir>`
   - `--scan-dir` lets the scan read minSdkVersion, which scopes the Janus finding to the affected API range
3. The scheme check uses `apksigner` when the Android SDK build-tools are installed, and otherwise parses the APK Signing Block directly. The output states which path was used: say so in the report rather than implying apksigner verified the signatures when it was not present
4. Interpret the results:
   - **v1 only** is Janus, CVE-2017-13156: a prepended DEX executes while the v1 signature still verifies, so an installed app's code can be replaced without breaking its signature. Only API 21-26 load the prepended DEX, so check minSdkVersion before stating impact
   - **Android debug certificate** means anyone can build an APK the platform treats as this app, because the debug key ships with every SDK install. Signature-level permissions, sharedUserId and any self-signature check are all defeated
   - **Missing v3** is operational rather than exploitable: the signing key cannot be rotated if it is ever compromised
   - **SHA-1 or a short key** is a weakness in the certificate, not in the app's code
5. Before reporting any of it, confirm the artifact is the one distributed to users. A debug-signed or v1-only APK that came from a CI job or a repackaging step says nothing about the published app
6. Record the signer SHA-256 fingerprint in the report's scope section, so the assessment is tied to the exact build that was tested
7. Record validation decisions with `triage-finding.sh` as for any other candidate

This scan is read-only and never modifies the APK.
