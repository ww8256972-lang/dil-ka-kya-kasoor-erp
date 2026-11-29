# Finding Validation & Confidence Reference

Automated scanners (grep/regex, even AST tools) produce candidates, not conclusions.
This reference defines how to triage scanner output into reportable findings, so the
assessment report carries signal - not a wall of unverified pattern hits.

The guiding rule, adopted from MASTG practice and the agentic-validation literature
(arXiv:2508.21579, which cut false positives ~93% with an independent validation pass):

> **Never report a bare grep hit.** Every finding must be independently re-derived from
> the decompiled source before it appears in the report.

## Confidence classes

Tag every finding with one of these. The scripts already emit a `**Confidence**:` field;
this defines what each level *means* and what evidence it requires.

| Class | Meaning | Evidence required |
|-------|---------|-------------------|
| **CONFIRMED** | Proven true with reproducible evidence | Runtime proof (Frida/traffic/PoC) **or** an unambiguous static fact (e.g. `android:exported="true"` + no permission on a sensitive component) |
| **LIKELY** | Strong static signal, behavior consistent with a real issue | The matched code path is reachable and the surrounding logic confirms intent (read the method, not just the line) |
| **NEEDS DYNAMIC CONFIRMATION** | Pattern matched but exploitability depends on runtime state | A candidate that can only be settled by instrumentation or live testing |
| **INFORMATIONAL / FALSE-POSITIVE-PRONE** | Matched a pattern that is frequently benign | Test code, sample data, library defaults, commented-out code, dead code |

Severity describes impact; confidence describes how sure you are. Report both. A
CRITICAL-severity / NEEDS-DYNAMIC finding must not be presented as a confirmed breach.
Confidence written by a scanner is still candidate metadata. Promotion to a validated
finding requires an explicit `triage-finding.sh` decision with an independent rationale;
normalization never infers validation from words such as `confirmed` in scanner output.

## The validation pass (do this before writing the report)

For each candidate the scanners produced, run an **independent re-check** - do not trust
the scanner's self-report. Re-open the cited `file:line`, read the surrounding code, and
answer:

1. **Is the code reachable?** Is the class/method actually invoked, or is it dead/library
   code? An unused `TrustManager` that accepts all certs but is never wired into a client
   is not a network finding.
2. **Is the match real or coincidental?** Did the regex catch the actual construct, or a
   substring in a comment, string literal, or unrelated identifier?
3. **Does the context change severity?** A hardcoded key guarded by `BuildConfig.DEBUG`,
   a cleartext URL that only hits `localhost`, an exported component that requires a
   signature permission - context can downgrade or eliminate the finding.
4. **What is the minimal proof?** State the single fact that makes it true. If you can't,
   it is at best NEEDS DYNAMIC CONFIRMATION.

A practical pattern when driving this with an agent: for each candidate, spawn a
skeptical second pass whose job is to **refute** the finding ("assume this is a false
positive - what evidence rules it out?"). Keep only findings that survive refutation, and
record *why* they survived as the evidence.

## Common false-positive sources (downgrade or drop)

- **Test/sample directories**: `*/test/`, `*/androidTest/`, `*/samples/`, `*Example*`,
  fixtures, demo configs.
- **Third-party libraries**: matches under SDK packages (use `--app-package` to scope
  scanners to first-party code when chasing precision).
- **Debug-gated code**: anything behind `BuildConfig.DEBUG`, `if (DEBUG)`, debug flavors.
- **Placeholder secrets**: `YOUR_API_KEY`, `xxxx`, `changeme`, `example`, all-zero keys,
  documentation snippets.
- **Format-only matches**: a string that *looks* like a key but fails its format/length
  rule (the secret scanner already declassifies these to INFO - honor that).
- **Inert sinks**: `addJavascriptInterface` on a WebView that only loads bundled
  `file:///android_asset` content with JS disabled.

## What "good evidence" looks like

- The exact class and method signature, not just a line number.
- The call chain showing the dangerous code is reached from an entry point.
- For runtime claims: Frida output, an intercepted request/response, or a PoC component.
- For configuration claims: the manifest/NSC excerpt that proves it.
- For cross-app `ContentProvider` claims, do not treat `adb shell content query` alone
  as proof that an ordinary app can access the provider. The shell command may use
  privileged external-provider APIs. Reproduce the read through
  `ContentResolver.query` in a separate app UID without a provider permission;
  record the caller/target UIDs, requested permissions, and a minimal result
  (such as row count) without logging secrets. If that is not possible, keep
  cross-app exploitability as a static hypothesis.

## Tooling that strengthens validation

- `frida-targets.sh` / `frida-session.sh` - turn NEEDS-DYNAMIC candidates into CONFIRMED.
- `firebase-scan.sh --confirm-active-testing` - actively validates misconfig candidates.
- Optional AST/dataflow scanners (`mobsfscan`, `semgrep`) cross-check grep findings; agreement
  across independent tools raises confidence, disagreement flags a candidate for manual review.

Map the validated finding to its MASVS control using `owasp-mastg-map.md` and emit it with
the finding template there.
