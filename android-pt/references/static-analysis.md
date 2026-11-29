# Static Analysis Reference

## Table of Contents
1. [Decompilation Workflow](#decompilation-workflow)
2. [Manifest Analysis Checklist](#manifest-analysis-checklist)
3. [Code Pattern Analysis](#code-pattern-analysis)
4. [Secret Detection Patterns](#secret-detection-patterns)
5. [Storage Security](#storage-security)
6. [Crypto Analysis](#crypto-analysis)
7. [IPC Security](#ipc-security)
8. [WebView Security](#webview-security)
9. [Intent Security](#intent-security)
10. [Privacy Analysis](#privacy-analysis)

---

## Decompilation Workflow

### Tool Selection
- **jadx** (primary): Produces readable Java/Kotlin source. Use `jadx --deobf` for obfuscated apps to get consistent naming.
- **apktool** (complementary): Produces smali code + decoded resources. Essential for `AndroidManifest.xml`, resource files, and native libs that jadx doesn't extract.

### Recommended Order
```bash
# 1. Full resource extraction with apktool
apktool d -f -o ./apktool-output target.apk

# 2. Java/Kotlin source decompilation with jadx
jadx --deobf --show-bad-code -d ./jadx-output target.apk

# 3. For XAPK bundles: extract first, then decompile each APK
unzip target.xapk -d ./xapk-contents
# Process base.apk + split APKs individually
```

### Framework Detection (do this immediately after decompilation)
```bash
# Flutter
ls apktool-output/lib/*/libflutter.so 2>/dev/null && echo "FLUTTER DETECTED"

# React Native
ls apktool-output/assets/index.android.bundle 2>/dev/null && echo "REACT NATIVE DETECTED"
ls apktool-output/lib/*/libhermes.so 2>/dev/null && echo "HERMES ENGINE DETECTED"

# Xamarin / .NET MAUI
ls apktool-output/assemblies/*.dll 2>/dev/null && echo "XAMARIN/.NET MAUI DETECTED"

# Unity
ls apktool-output/lib/*/libil2cpp.so 2>/dev/null && echo "UNITY (IL2CPP) DETECTED"
ls apktool-output/assets/bin/Data/Managed/*.dll 2>/dev/null && echo "UNITY (MONO) DETECTED"
```
If a cross-platform framework is detected, read `references/cross-framework.md` BEFORE proceeding - the analysis workflow changes significantly.

### Handling Obfuscation
When encountering ProGuard/R8 obfuscated code:
- Use `--deobf` flag in jadx to assign readable names
- Focus on string constants and API calls - these survive obfuscation
- Look for `proguard/mapping.txt` in the APK (sometimes left in debug builds)
- Trace from known entry points (Activities declared in manifest -> their `onCreate` -> deeper calls)
- Native methods (`native` keyword) point to JNI functions in `.so` files - use `nm -D` to list exports

### When Decompilation Fails
If jadx produces garbled output for specific classes:
- Try `--show-bad-code` to get partial output with error annotations
- Fall back to apktool's smali output for those specific classes (see [Smali Analysis](#smali-analysis))
- Consider that heavy obfuscation (DexGuard, iXGuard) may encrypt classes at runtime - these require dynamic analysis (Phase 3)

### Smali Analysis
When jadx fails or you need to patch the APK, work with smali code:

**Key smali syntax:**
```smali
# Method return types
V = void, Z = boolean, I = int, J = long, B = byte
L<class>; = object reference (e.g., Ljava/lang/String;)
[<type> = array (e.g., [B = byte array)

# Boolean operations
const/4 v0, 0x0    # false
const/4 v0, 0x1    # true
return v0           # return the boolean

# Method invocation
invoke-virtual {p0}, Lcom/example/RootCheck;->isRooted()Z
move-result v0      # result in v0
```

**Common patches:**
```smali
# Force method to return false (bypass boolean check):
.method public isRooted()Z
    .locals 1
    const/4 v0, 0x0    # Changed from 0x1 to 0x0
    return v0
.end method

# NOP a method call (prevent execution):
# Replace invoke-xxx line with nop
nop
```

**Repackaging after smali patch:**
```bash
apktool b apktool-output -o modified.apk
# Sign with uber-apk-signer or jarsigner
java -jar uber-apk-signer.jar --allowResign -a modified.apk
```

---

## Manifest Analysis Checklist

Analyze `AndroidManifest.xml` for these security-relevant attributes:

### Application-Level
| Attribute | Risk | MASVS Control |
|-----------|------|---------------|
| `android:debuggable="true"` | Critical: allows debugging and memory inspection | MASVS-RESILIENCE-4 |
| `android:allowBackup="true"` | Context-dependent backup exposure; verify OS version, target SDK, backup rules, OEM behavior, and sensitive data inclusion | MASVS-STORAGE-2 |
| `android:usesCleartextTraffic="true"` | High: HTTP traffic allowed | MASVS-NETWORK-1 |
| `android:networkSecurityConfig` absent | Review required: platform trust defaults apply, but pinning may still exist in code | MASVS-NETWORK-1 / MASVS-NETWORK-2 |
| `android:extractNativeLibs="true"` | Info: native libs accessible on disk | - |
| `minSdkVersion` < 24 | Medium: misses important security features | MASVS-CODE-1 |
| `targetSdkVersion` materially below the current platform requirement | Context-dependent: newer platform restrictions may not apply | MASVS-CODE-1 |

### Exported Components
An exported component is accessible to other apps. Check:
- `android:exported="true"` (explicit)
- Intent filters present without `exported="false"` (implicit export on SDK < 31)
- Components with `android:permission` attribute -> check if protection is sufficient

For each exported component, assess:
- **Activities**: Can they be launched directly to bypass auth? Deep links? Can they be used for intent redirection?
- **Services**: Can they be bound to? Do they expose sensitive operations? Foreground service types declared?
- **Broadcast Receivers**: Can they be triggered externally? Do they trust the sender?
- **Content Providers**: Are they queryable? Do they enforce permissions? SQL injection? Path traversal?

### Permissions
- Custom permissions with `android:protectionLevel="normal"` -> any app can request them
- Dangerous permissions without runtime checks in code -> user may have revoked
- Signature permissions -> only apps signed with same cert can use
- Excessive permissions that don't match app functionality -> privacy concern (MASVS-PRIVACY-1)

### Deep Links / App Links
Look for intent filters with `<data android:scheme="..." />`:
- `http/https` schemes with `autoVerify="true"` -> App Links (verified, harder to hijack)
- Custom schemes (`myapp://`) -> Deep Links (unverified, any app can register same scheme - hijack risk)
- Check if deep link handlers validate input parameters (path traversal, injection)

---

## Code Pattern Analysis

### Authentication & Session Management
Search for these patterns in both Java and Kotlin files:
```
# Token storage
SharedPreferences.*token
SharedPreferences.*session
SharedPreferences.*auth
getSharedPreferences.*MODE_WORLD_READABLE  # Critical: world-readable prefs
edit().putString.*token                     # Kotlin SharedPrefs
EncryptedSharedPreferences                  # Positive: encrypted storage

# Credential Manager (Android 14+)
CredentialManager
GetCredentialRequest
CreatePublicKeyCredentialRequest     # Passkeys
GetPasswordOption                    # Password autofill

# Biometric authentication
BiometricPrompt
FingerprintManager  # Deprecated but still used
# Check if crypto-based (CryptoObject) or event-based (callback only)
# Event-based biometric auth is bypassable
CryptoObject  # Positive: crypto-bound biometric

# WebView auth
WebView.*loadUrl
setJavaScriptEnabled(true)  # + addJavascriptInterface = RCE risk
```

### Network Communication
```
# HTTP clients (Java + Kotlin)
OkHttpClient
Retrofit
HttpURLConnection
HttpClient
Ktor              # Kotlin multiplatform HTTP client
Fuel              # Kotlin HTTP library

# URL construction
URL(
URI(
buildUpon()
toHttpUrl()       # OkHttp Kotlin extension

# Trust managers (pinning or bypass)
X509TrustManager
SSLSocketFactory
HostnameVerifier
checkServerTrusted

# Cleartext indicators
"http://"  # (not https)

# Kotlin coroutine network calls
suspend fun.*api
withContext(Dispatchers.IO)
```

### Data Storage
```
# SQLite (check for encryption)
SQLiteDatabase
Room
openOrCreateDatabase
# If no SQLCipher/SQLite encryption -> data at rest unprotected
RoomDatabase      # Kotlin Room
@Database         # Room annotation

# File storage
openFileOutput.*MODE_WORLD_READABLE   # Critical
openFileOutput.*MODE_WORLD_WRITEABLE  # Critical
getExternalFilesDir    # External storage - readable by other apps (pre-scoped-storage)
Environment.getExternalStorageDirectory  # Shared storage (deprecated)

# Logging
Log.d(
Log.v(
Log.i(
System.out.print
Timber.d(         # Timber logging library (Kotlin)
println(          # Kotlin
# Sensitive data in logs is readable via logcat
```

### Crypto Implementation
```
# Weak algorithms
DES
DESede
RC4
MD5
SHA1   # (when used for integrity, not HMAC)
ECB    # Electronic Codebook mode
Blowfish

# Hardcoded keys
SecretKeySpec(
"AES".*new byte[]
IvParameterSpec.*new byte[]  # Static IV
SecretKeySpec.*toByteArray() # Kotlin

# Proper patterns (note these as positive findings)
KeyStore.getInstance("AndroidKeyStore")
KeyGenParameterSpec.Builder
EncryptedSharedPreferences
EncryptedFile
```

---

## Secret Detection Patterns

Search the decompiled source for:

### API Keys & Tokens
```regex
(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["'][a-zA-Z0-9_\-]{16,}["']
(?i)(access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*["'][a-zA-Z0-9_\-\.]{16,}["']
```

### Cloud Service Identifiers
```regex
AIza[0-9A-Za-z_-]{35}                    # Google API Key
AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}  # Firebase Cloud Messaging
[0-9]+-[a-z0-9]{32}\.apps\.googleusercontent\.com  # Google OAuth
```

### AWS
```regex
AKIA[0-9A-Z]{16}           # AWS Access Key
(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["'][A-Za-z0-9/+=]{40}["']
```

### Private Keys & Certs
```regex
-----BEGIN (RSA |EC )?PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
```

### Endpoints & URLs
```regex
https?://[a-zA-Z0-9._-]+\.(internal|local|dev|staging|test)\b
https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}
```

The `scripts/find-secrets.sh` script automates these searches (including .kt, .smali, .js files). Run it against the jadx output directory.

---

## Storage Security

### SharedPreferences
Location on device: `/data/data/<package>/shared_prefs/`
- Check MODE: `MODE_PRIVATE` is correct, `MODE_WORLD_READABLE/WRITEABLE` is critical
- Check content: tokens, passwords, PII stored in plaintext?
- EncryptedSharedPreferences (Jetpack Security) is the recommended approach

### SQLite Databases
Location on device: `/data/data/<package>/databases/`
- Unencrypted by default - check for SQLCipher usage
- Search for sensitive data in table schemas
- Check for SQL injection in Content Providers (`rawQuery` with concatenated strings)

### Internal vs External Storage
- Internal (`/data/data/<package>/files/`) - protected by Linux permissions
- External (`/sdcard/Android/data/<package>/`) - readable by other apps with storage permission (pre-Android 11)
- Shared external storage - scoped storage enforced on Android 11+, but apps targeting older APIs may still have broad access

### Keystore Usage
Android Keystore is the correct place for cryptographic keys:
- Check if keys are hardware-backed (`isInsideSecureHardware()`)
- Check key usage restrictions (biometric binding, time-based validity)
- StrongBox availability (dedicated secure element)

---

## Crypto Analysis

### Common Weaknesses
| Pattern | Issue | MASVS Control |
|---------|-------|---------------|
| `Cipher.getInstance("AES")` | Defaults to ECB mode | MASVS-CRYPTO-1 |
| `Cipher.getInstance("AES/ECB/...")` | ECB mode doesn't hide patterns | MASVS-CRYPTO-1 |
| Hardcoded IV bytes | IV reuse breaks CBC/GCM security | MASVS-CRYPTO-1 |
| `SecretKeySpec(hardcodedBytes, "AES")` | Key extractable from APK | MASVS-CRYPTO-2 |
| `MessageDigest.getInstance("MD5")` | Broken hash for any security use | MASVS-CRYPTO-1 |
| `SecureRandom` with fixed seed | Predictable output | MASVS-CRYPTO-1 |
| Custom crypto implementation | Almost always flawed | MASVS-CRYPTO-1 |
| DES or 3DES for encryption | Weak/deprecated block cipher | MASVS-CRYPTO-1 |
| RSA without OAEP padding | Vulnerable to padding oracle attacks | MASVS-CRYPTO-1 |

### Correct Patterns (positive findings)
- `KeyGenerator` with `KeyGenParameterSpec` and Android Keystore
- `Cipher.getInstance("AES/GCM/NoPadding")` with random IV
- `PBKDF2WithHmacSHA256` for key derivation from passwords
- `EncryptedSharedPreferences` from Jetpack Security
- `EncryptedFile` for file encryption

---

## IPC Security

### Content Provider Injection
If exported Content Providers use `rawQuery()` or concatenate user input:
```java
// Vulnerable pattern
String query = "SELECT * FROM users WHERE name = '" + userInput + "'";
db.rawQuery(query, null);

// Secure pattern
db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{userInput});
```

Testing with adb:
```bash
# Query an exported content provider
adb shell content query --uri content://com.example.app.provider/users
adb shell content query --uri "content://com.example.app.provider/users' OR '1'='1"
```

### Content Provider Path Traversal
```java
// Vulnerable: uses user-supplied path without validation
public ParcelFileDescriptor openFile(Uri uri, String mode) {
    File file = new File(getContext().getFilesDir(), uri.getLastPathSegment());
    return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
}
// Attack: content://com.example.app.provider/../../etc/passwd
```

### Intent Injection
If exported components read extras without validation:
```java
// Vulnerable: trusts intent data for file operations
String path = getIntent().getStringExtra("file_path");
File f = new File(path);  // Path traversal possible
```

### Intent Redirection
```java
// Vulnerable: forwards an attacker-controlled intent
Intent next = getIntent().getParcelableExtra("next_intent");
startActivity(next);  // Attacker can launch any internal component
```
This is critical because it lets an attacker access non-exported components.

### PendingIntent Security
```java
// Vulnerable on API < 34: mutable + implicit
PendingIntent.getActivity(context, 0, new Intent("ACTION"),
    PendingIntent.FLAG_MUTABLE);  // Can be intercepted

// Secure: immutable or explicit
PendingIntent.getActivity(context, 0, explicitIntent,
    PendingIntent.FLAG_IMMUTABLE);
```
On Android 14+ (API 34), mutable PendingIntents with implicit intents throw an exception. Test apps targeting lower APIs.

### Broadcast Security
- `LocalBroadcastManager` (deprecated) or `LiveData` -> app-internal, safe
- `sendBroadcast()` without permission -> any app receives it
- `registerReceiver()` without permission -> any app can send to it
- On Android 14+: `RECEIVER_NOT_EXPORTED` flag required for non-exported receivers

### ZIP Path Traversal (ZipSlip)
If the app extracts ZIP files without validating entry paths:
```java
// Vulnerable pattern
ZipEntry entry = zipStream.getNextEntry();
File file = new File(destDir, entry.getName());
// entry.getName() could be "../../malicious.dex"

// Secure: validate that extracted path stays within target directory
File file = new File(destDir, entry.getName());
if (!file.getCanonicalPath().startsWith(destDir.getCanonicalPath())) {
    throw new SecurityException("ZipSlip detected");
}
```

---

## WebView Security

### High-Risk Configurations
| Setting | Risk | Check |
|---------|------|-------|
| `setJavaScriptEnabled(true)` | Enables JS execution | Combined with `addJavascriptInterface` = potential RCE on API < 17 |
| `addJavascriptInterface(obj, "name")` | Exposes Java object to JS | On API < 17: all public methods accessible including reflection. On API 17+: only `@JavascriptInterface` annotated methods. |
| `setAllowFileAccess(true)` | File system access from WebView | Default true on API < 30. Can read files in app's data directory. |
| `setAllowFileAccessFromFileURLs(true)` | JS in file:// can read other file:// URLs | Default true on API < 16. Enables local file exfiltration. |
| `setAllowUniversalAccessFromFileURLs(true)` | JS in file:// can access any origin | Default true on API < 16. Enables cross-origin data theft. |
| `onReceivedSslError` + `handler.proceed()` | Accepts invalid SSL certificates | Man-in-the-middle attack possible on WebView content. |

### WebView URL Validation
Check if the app validates URLs before loading them in WebViews:
```java
// Vulnerable: loads attacker-controlled URL
String url = getIntent().getStringExtra("url");
webView.loadUrl(url);  // Could load file:///data/data/... or javascript:...

// Secure: whitelist-based validation
if (url.startsWith("https://trusted-domain.com/")) {
    webView.loadUrl(url);
}
```

---

## Intent Security

### Deep Link Parameter Injection
Check if deep link handlers properly validate parameters:
```java
// Vulnerable: uses deep link parameter as URL without validation
Uri data = getIntent().getData();
String redirectUrl = data.getQueryParameter("redirect");
webView.loadUrl(redirectUrl);  // Attacker controls the URL

// Vulnerable: uses deep link parameter in file operations
String filePath = data.getQueryParameter("file");
readFile(filePath);  // Path traversal
```

### Implicit Intent Leakage
If the app sends sensitive data via implicit intents:
```java
// Vulnerable: any app can register for this action
Intent intent = new Intent("com.example.SHARE_DATA");
intent.putExtra("token", authToken);
sendBroadcast(intent);  // Token leaked to any app

// Secure: explicit intent or permission-protected broadcast
Intent intent = new Intent(this, SpecificReceiver.class);
sendBroadcast(intent, "com.example.PERMISSION_NAME");
```

---

## Privacy Analysis

### Tracking Identifiers
Search for usage of:
```
# Device identifiers
ANDROID_ID
Settings.Secure.getString.*android_id
TelephonyManager.getDeviceId     # IMEI (requires permission)
TelephonyManager.getImei
Build.SERIAL
BluetoothAdapter.getAddress       # MAC address
WifiInfo.getMacAddress

# Advertising ID
AdvertisingIdClient
getAdvertisingIdInfo

# Analytics SDKs
com.google.firebase.analytics
com.google.android.gms.analytics
com.facebook.appevents
com.appsflyer
com.adjust.sdk
com.mixpanel
```

### Data Collection Assessment
- What data does the app collect?
- Is there a privacy policy accessible in-app?
- Are consent dialogs shown before data collection?
- Can the user delete their data?
- Are analytics SDKs configured to respect user opt-out?

---

## MASVS Coverage Map

| Area | MASVS Controls | Key Activities |
|------|---------------|----------------|
| Data Storage | MASVS-STORAGE-1, MASVS-STORAGE-2 | SharedPrefs, SQLite, files, logs, backups, clipboard, FLAG_SECURE |
| Crypto | MASVS-CRYPTO-1, MASVS-CRYPTO-2 | Algorithm strength, key management, IV/nonce reuse |
| Authentication | MASVS-AUTH-1, MASVS-AUTH-2, MASVS-AUTH-3 | Auth flow, token handling, biometric implementation, step-up auth, Credential Manager |
| Network | MASVS-NETWORK-1, MASVS-NETWORK-2 | TLS config, cleartext, certificate pinning |
| Platform | MASVS-PLATFORM-1, -2, -3 | Exported components, IPC, WebView, deep links, tapjacking, PendingIntents |
| Code Quality | MASVS-CODE-1 to -4 | SDK versions, app updates, dependency vulns, input validation |
| Resilience | MASVS-RESILIENCE-1 to -4 | Root/integrity detection, anti-tampering, obfuscation, anti-debug/hook |
| Privacy | MASVS-PRIVACY-1 to -4 | Data minimization, tracking, transparency, user control |

Consult `references/owasp-mastg-map.md` for the complete mapping with finding templates.
