---
description: Extract API endpoints, URLs, Retrofit routes, GraphQL and deep links
---

Map the app's remote attack surface: API endpoints, URLs, Retrofit and GraphQL routes, and
deep links declared in the manifest.

Target directory: $ARGUMENTS

Steps:
1. If no directory is given in $ARGUMENTS, find the most recent `scan-*` directory and use its `decompiled/` path
2. Run: `bash android-pt/scripts/extract-endpoints.sh <directory> --output <scan-dir>`
3. Review `endpoints.json` and separate:
   - First-party API hosts from third-party SDK and analytics endpoints
   - Production hosts from internal, staging, debug or localhost hosts, which are a finding in a release build
   - Cleartext `http://` endpoints, which correlate with the Network Security Config findings from `vuln-scan.sh`
4. For deep links, note the scheme, host and path pattern, and whether the manifest declares `autoVerify="true"`. An unverified BROWSABLE filter can be claimed by any installed app
5. Do not probe any endpoint. Endpoint testing is active testing against possibly third-party infrastructure: it needs separate, explicit authorization that covers the backend, not just the app

Treat the extracted list as the input to a review, not as findings. An endpoint string in the
binary does not prove the app calls it, and does not prove the backend is in scope.
