---
description: Record an analyst validation decision for a scanner candidate
---

Record an auditable validation decision that promotes a scanner candidate to a finding, or
rejects it. This is the only path by which a candidate becomes a validated finding: no
scanner output, and no `Confidence: CONFIRMED` written by a detector, is ever enough.

Arguments: $ARGUMENTS

Steps:
1. If no findings directory is given in $ARGUMENTS, find the most recent `scan-*` directory and use its `findings/` path
2. Read `android-pt/references/finding-validation.md` before deciding anything
3. List the candidates: `python3 -c "import json;d=json.load(open('<findings>/findings-index.json'));[print(f['id'],f['severity'],f['validation_status'],f['title']) for f in d['findings']]"`
4. For the candidate under review, re-derive it independently. Open the cited file and line yourself; do not trust the evidence block:
   - Is the code reachable from an entry point an attacker controls?
   - Do the guards on the path actually stop the attack, or only look like they do?
   - For a manifest or Network Security Config finding the claim is structural, so verify the structure: is the component reachable, does the permission guarding it isolate anything, does the config apply to the release build?
   - Is this app code, or a third-party library the app never calls that way?
5. Choose the status honestly:
   - `validated` - the full path from attacker-controlled input to impact is established by reading the code
   - `needs_dynamic` - the static path is plausible but reachability or impact needs a runtime check
   - `rejected` - a false positive; record why so it is not re-triaged later
6. Run: `bash android-pt/scripts/triage-finding.sh <findings-dir> --id <APT-ID> --status <status> --confidence <CONFIRMED|LIKELY|NEEDS_DYNAMIC_CONFIRMATION|INFORMATIONAL> --rationale "<what you verified, in your own words>"`
7. Add `--evidence <file:line>` once per source location or runtime artifact that supports the decision. Add `--severity`, `--maswe` and `--mastg-test` only when you have checked the identifier, never inferred from a keyword
8. Regenerate the report so the decision is reflected: `bash android-pt/scripts/generate-report.sh <findings-dir> --output <report.md>`

The rationale is stored in `validation-overrides.json` and survives later normalization runs, so
write it for a reader who will audit the assessment months from now. A rationale that only
restates the finding title is not a validation.
