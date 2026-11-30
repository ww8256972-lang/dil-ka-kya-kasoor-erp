# Security Phase 2/3 — applied changes and verification status

**No production deploy. No live Firebase data/rules/functions touched. No secrets printed. No file deleted. `.backup/` preserved. No `origin`/`dil_ka_kya_kasoor`. Not claiming `100% secure`.**

## Applied (reversible; committed on `security-phase1-audit`)

1. **`isBootstrappedAdminEmail` false-open removed** (`firestore.rules`): removed `!exists(/.../portalCredentials/waqar)`. Admin bootstrap no longer becomes admin merely because `portalCredentials/waqar` is missing. Remaining paths: verified `samdkhan8256972@gmail.com`; `waqar@portal.waqarinstitute.in` requires `email_verified==true` **and** `role()=='admin'`. No hardcoded admin password. No data change. **Not emulator-tested.**
2. **`issueStudentRegistrationNumber` callable + App Check + rate limit** (`functions/index.js`): `onRequest` → `onCall`; `request.auth`; `request.app`; admin check; `checkAndConsumeServerRateLimit('registration:<uid>',20)`; `maxRetries=5`; returns `{registrationNumber}` for `FirebaseFunctions.getHttpsCallable`; `HttpsError`. `maxInstances:20`. **No `firebase deploy`. Runtime not verified.** Existing `onRequest` HTTP callers are a compatibility risk — **do not deploy without approval/testing.**
3. **`maxInstances`** on Cloud Functions `onRequest`/`onCall` options (`issuePortalCustomToken`, `rotateAdminPortalCredentials`, `streamInstituteAiTutor`, `startExamSession`, `gradeExamSubmission`, `sealAuditChainEvent`, `verifyAuditHashChain`, `issueStudentRegistrationNumber`). Timeouts unchanged. No `npm audit fix`. No blind upgrade.
4. **`storage.rules` created** + `firebase.json` `storage` block. Deny-by-default `allow read, write: if false`. No production Storage file touched. **Because no full Firebase Storage inventory was proven, deploying this could break unknown existing Storage access — manual review required.**
5. **`.gitignore` secret patterns** added: `.env.*`, `!.env.example`, `*.env`, `*.jks`, `*.keystore`, `*.p12`, `*.pem`, `*.cer`, `*.der`, `*.pkcs12`, `*service-account*.json`, `*.service-account*.json`, `local.properties`, `node_modules/`, `**/node_modules/`. `.env.example` kept. `.backup/` untouched/not committed.
6. **PII-safe Firestore error logs** (`app/.../FirestoreErrorHandler.kt`): no `email`, `displayName`, `photoUrl`, `tenantId`, `userId`, provider identity in `toJsonString`; `providerInfo=[]`; no nested `error` in `Log.e`; message truncation. No log output produced. **Not runtime-verified.**
7. **Existing security preserved**: no `firestore.rules` reset; no `storage.rules` replacing existing (none found); no `firebase.json` reset; no `android-ci`/`android-release` workflow changes; no feature removal; no face biometric/login/portal/AI failover change; no `origin`; no force push; no `ADMIN_BOOTSTRAP_*` in app; no hardcoded admin password.

## NOT applied / NOT VERIFIED

- **No full remediation of every NOT-VERIFIED finding** in `docs/security-phase1-audit.md`: full Gradle audit, full `hasOnly` field-by-field rules, every log/catch, every upload path, malware scanner, App Check console, Firebase Auth abuse, real malware scanning, 100k scale, emulator attacks, backup existence, full `gitleaks` history + APK/AAB, `npm audit` Gradle, `osv-scanner`, release build, full test suite, `adminEncryptedStore...` pre-existing CI failure. **Do not call secure.**
- **Rate limiting**: `checkAndConsumeServerRateLimit` existing transaction + in-memory fallback not changed; `issueStudentRegistrationNumber` now rate-limited; other findings not fully remediated. **NOT VERIFIED at scale.**
- **App Check**: `issueStudentRegistrationNumber` now requires `request.app`; existing `verifyAppCheckBestEffort` login behavior unchanged; `rotateAdminPortalCredentials` strict unchanged; sideloaded APK impact **NOT VERIFIED**. App Check ≠ authentication.
- **`onCall` conversion**: `StudentRegistrationNumberClient` already uses `getHttpsCallable`; `onCall` + App Check + envelope **not runtime-tested**; no other HTTP caller inventory. **Stop/deploy only after approval.**
- **Storage**: no real Firebase Storage upload inventory; deny-by-default **not** verified against existing files; app-side Excel/PDF/image path traversal/zip-bomb/formula injection/malware not fully remediated. **No files moved/deleted.**

## Verification run

- `node --check functions/index.js` → OK.
- `node --test functions/test/security_adversarial.test.js` → `tests 24`, `pass 24`, `fail 0`.
- `git diff --check` → OK.
- `firebase.json` JSON parse → OK.
- `npm test` in `functions/` → **NOT AVAILABLE** (`Missing script: test`); not counted as pass. Use explicit `node --test`.
- **No `firebase deploy`. No production. No `firebase emulators` attack run. No paid AI. No secret scan tool. No full app build on 3.5 GB phone. `:app` CI not re-verified in this step.** Latest known CI `Run Unit Tests` `adminEncryptedStore...` failure not fixed here. `:shared-crypto` not a module; `security-gateway` `lint` not used.

**Skills used:** `using-superpowers`, `android-pt`. No active testing/Frida/Firebase probes.

## Pushed

`dil_erp` branch `security-phase1-audit`. Changes pushed; no production deploy.
