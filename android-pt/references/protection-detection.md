# Protection Mechanism Detection Reference

## Table of Contents
1. [Root Detection](#root-detection)
2. [SSL/Certificate Pinning](#sslcertificate-pinning)
3. [Anti-Tampering & Integrity](#anti-tampering--integrity)
4. [Anti-Debugging](#anti-debugging)
5. [Anti-Hooking (Frida/Xposed Detection)](#anti-hooking)
6. [Emulator Detection](#emulator-detection)
7. [Obfuscation Identification](#obfuscation-identification)
8. [Play Integrity API](#play-integrity-api)

---

## Root Detection

### Common Libraries
| Library | Detection Signatures |
|---------|---------------------|
| **RootBeer** | `com.scottyab.rootbeer.RootBeer`, `isRooted()`, `isRootedWithoutBusyBoxCheck()` |
| **Play Integrity API** | `PlayIntegrityManager`, `IntegrityTokenRequest`, `IntegrityTokenResponse`, `IntegrityServiceException` |
| **Custom implementations** | Search patterns below |

### Code Patterns to Search (Java & Kotlin)
```
# File-based checks
"/system/app/Superuser.apk"
"/system/xbin/su"
"/sbin/su"
"/system/bin/su"
"/data/local/bin/su"
"/data/local/xbin/su"
"com.noshufou.android.su"
"com.thirdparty.superuser"
"eu.chainfire.supersu"
"com.topjohnwu.magisk"

# Command execution checks
Runtime.getRuntime().exec
ProcessBuilder
"which su"
"id"   # checking for uid=0

# Build property checks
Build.TAGS   # contains "test-keys" on rooted
ro.debuggable
ro.secure

# Package manager checks
getPackageInfo("com.topjohnwu.magisk")
getPackageInfo("eu.chainfire.supersu")
getPackageInfo("com.koushikdutta.superuser")

# Kotlin-specific patterns
ProcessBuilder(listOf("which", "su"))
Runtime.getRuntime().exec(arrayOf("su"))
```

### Classification
- **Level 1 (Basic)**: File existence checks only - trivially bypassable with Frida
- **Level 2 (Moderate)**: Multiple checks + native layer validation
- **Level 3 (Advanced)**: Play Integrity API (Device/Strong verdict) + server-side attestation + runtime checks
- **Level 4 (Hardened)**: All above + integrity checks on the checking code itself + native anti-hooking

---

## SSL/Certificate Pinning

### Implementation Types

#### 1. Network Security Config (XML-based)
Location: `res/xml/network_security_config.xml` (referenced in manifest)
```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-digest alg="SHA-256">BASE64_HASH_HERE</pin-digest>
    </domain-config>
</network-security-config>
```
Detection: Search for `network_security_config` in manifest, then read the XML.

#### 2. OkHttp CertificatePinner
```java
CertificatePinner.Builder()
    .add("api.example.com", "sha256/HASH...")
    .build()
```
```kotlin
// Kotlin DSL variant
val certificatePinner = CertificatePinner.Builder()
    .add("api.example.com", "sha256/HASH...")
    .build()

val client = OkHttpClient.Builder()
    .certificatePinner(certificatePinner)
    .build()
```
Detection: Search for `CertificatePinner`, `.add(`, `sha256/`.

#### 3. Custom TrustManager
```java
TrustManagerFactory
X509TrustManager
checkServerTrusted
SSLContext.init
```
Detection: Search for custom implementations of `X509TrustManager`. Pay attention to `checkServerTrusted` - if it's empty or only logs, it's a BYPASS (trust-all), not pinning.

#### 4. Retrofit / OkHttp Interceptor
Pinning implemented as an OkHttp interceptor that checks cert hash.
Detection: Search for `Interceptor` implementations that access `chain.connection().handshake()`.

#### 5. Third-Party Libraries
| Library | Signatures |
|---------|-----------|
| TrustKit | `com.datatheorem.android.trustkit`, `TrustKit.initializeWithNetworkSecurityConfiguration` |
| CWAC-NetSecurity | `com.commonsware.cwac.netsecurity` |

#### 6. Flutter-Specific (BoringSSL)
Flutter apps use BoringSSL embedded in `libflutter.so` and do NOT respect system proxy or system certificate store.
Detection: Presence of `libflutter.so` in `lib/` directory.
See `references/cross-framework.md` for Flutter-specific pinning bypass.

### Key Distinction
- **Certificate Pinning** = checks the specific cert/public key (SECURITY CONTROL)
- **Trust-All TrustManager** = ACCEPTS all certs (VULNERABILITY, not protection)

If `checkServerTrusted()` is empty → this is an insecure trust-all, report it as a vulnerability under MASVS-NETWORK-1.

---

## Anti-Tampering & Integrity

### Signature Verification
```java
PackageManager.GET_SIGNATURES       // Deprecated but still used
PackageManager.GET_SIGNING_CERTIFICATES  // API 28+ replacement
PackageInfo.signatures              // Old API
PackageInfo.signingInfo             // API 28+
// App checks if its own signature matches the expected hash
// If repackaged/modified, signature changes → app detects tampering
```

### Checksum Validation
```java
// classes.dex checksum
CRC32
ZipFile
ZipEntry.getCrc()
// App verifies DEX file checksums at runtime
```

### Play Integrity API (replaces SafetyNet Attestation, fully discontinued at the end of January 2025)
```java
// Modern Play Integrity API
IntegrityManager
IntegrityTokenRequest
IntegrityTokenResponse
StandardIntegrityManager  // "Standard" requests for low-latency checks

// Server-side verification of device integrity
// Three verdict levels:
// - MEETS_BASIC_INTEGRITY: minimal check, easiest to spoof
// - MEETS_DEVICE_INTEGRITY: Google-certified device, locked bootloader
// - MEETS_STRONG_INTEGRITY: hardware-backed, secure boot, recent patches
```

### File Integrity Monitoring
```java
// App monitors its own files for changes
MessageDigest.getInstance("SHA-256")
// Applied to: APK file, DEX files, native libs, asset files
```

---

## Anti-Debugging

### Java/Kotlin-Level Detection
```java
// Debug flag check
ApplicationInfo.FLAG_DEBUGGABLE
android.os.Debug.isDebuggerConnected()
android.os.Debug.waitingForDebugger()

// Timing-based detection
System.currentTimeMillis()  // measured around operations
SystemClock.elapsedRealtime()
System.nanoTime()
// Large time gaps between checkpoints suggest debugger stepping
```

### Native-Level Detection
```c
// ptrace self-attach (prevents debugger from attaching)
ptrace(PTRACE_TRACEME, 0, 0, 0)

// Check /proc/self/status for TracerPid
// TracerPid != 0 means a debugger is attached

// Check /proc/self/wchan
// "ptrace_stop" indicates debugging

// Fork-based detection
// App forks itself and has child ptrace the parent
```

### Detection Signatures
Search decompiled code and native libraries for:
```
isDebuggerConnected
PTRACE_TRACEME
TracerPid
/proc/self/status
/proc/self/wchan
FLAG_DEBUGGABLE
waitingForDebugger
```

---

## Anti-Hooking

### Frida Detection Patterns
```
# Port-based detection
27042       # Default Frida server port
# App scans for listening sockets on known Frida ports

# Process-based detection
"frida-server"
"frida-agent"
"frida-gadget"
/proc/self/maps    # Frida injects into process memory maps

# Library-based detection
"frida"
"gadget"
# Scanning loaded libraries for Frida signatures

# Memory-based detection
# Scanning memory for Frida's characteristic strings/patterns
"LIBFRIDA"
"frida:rpc"

# D-Bus detection
# Frida uses D-Bus protocol for communication
# App opens D-Bus connection and sends auth message

# Named pipe detection
# Frida 17.x uses named pipes - apps scan /proc/self/fd for pipe patterns

# Thread-name detection
# Frida spawns threads with identifiable names (e.g., "gmain", "gdbus")
```

### Xposed Detection Patterns
```
# Stack trace inspection
"de.robv.android.xposed"
"XposedBridge"
"XposedHelpers"

# Class loading
XposedBridge.class
de.robv.android.xposed.XC_MethodHook

# LSPosed (modern Xposed replacement)
"org.lsposed"

# /proc/self/maps inspection for Xposed libraries
```

### Detection Library Identification
| Library | Signatures |
|---------|-----------|
| **ProGuard/R8** | Generic, built-in Android toolchain |
| **DexGuard** | `com.guardsquare`, class/string encryption at runtime |
| **iXGuard** | Same vendor, iOS counterpart patterns sometimes shared |
| **Arxan** | `com.arxan`, extensive native-level protections |
| **Promon SHIELD** | `io.promon`, environment integrity checks |
| **Appdome** | Build-time integration, various fusion patterns |
| **Verimatrix** | `com.insideapp`, runtime protection |

---

## Emulator Detection

### Common Checks
```java
// Build properties
Build.FINGERPRINT.contains("generic")
Build.MODEL.contains("Emulator")
Build.MODEL.contains("Android SDK")
Build.MANUFACTURER.contains("Genymotion")
Build.HARDWARE.contains("goldfish")
Build.HARDWARE.contains("ranchu")
Build.PRODUCT.contains("sdk")
Build.BOARD.contains("unknown")

// Telephony
TelephonyManager.getDeviceId()  // "000000000000000"
TelephonyManager.getNetworkOperatorName()  // "Android"
TelephonyManager.getSimOperatorName()  // "Android"

// Sensors
SensorManager.getDefaultSensor()  // Emulators lack real sensors

// File system
"/dev/socket/qemud"
"/dev/qemu_pipe"
"/system/lib/libc_malloc_debug_qemu.so"

// System properties (Kotlin)
SystemProperties.get("init.svc.qemud")
SystemProperties.get("ro.kernel.qemu")
```

---

## Obfuscation Identification

### ProGuard/R8 (Standard)
Indicators:
- Single-letter class names (`a.b.c.d`)
- Single-letter method names
- Preserved API entry points (Activities, Services retain original names)
- `proguard` folder or `mapping.txt` sometimes left in APK

### DexGuard (Advanced Commercial)
Indicators:
- String encryption (strings decrypted at runtime)
- Class encryption (classes loaded via custom ClassLoader)
- Asset/resource encryption
- Native library protection
- Control flow obfuscation (spaghetti code patterns)
- Signature: `com.guardsquare` package remnants

### Custom Obfuscation
Look for:
- Reflection-heavy code (`Class.forName`, `Method.invoke`)
- Dynamic class loading (`DexClassLoader`, `PathClassLoader`, `InMemoryDexClassLoader`)
- String construction from char arrays or byte arrays at runtime
- Control flow flattening (switch statements in while loops)

### Impact on Analysis
| Obfuscation Level | Static Analysis Impact | Recommended Approach |
|-------------------|----------------------|---------------------|
| None | Full visibility | Standard static analysis |
| ProGuard/R8 | Names obfuscated, logic intact | Focus on strings, API calls, data flow |
| DexGuard/iXGuard | Strings + classes encrypted | Requires dynamic analysis for encrypted parts |
| Custom + Native | Significant portions hidden | Heavy dynamic analysis with Frida |

---

## Play Integrity API

> **Note**: SafetyNet Attestation API was fully discontinued at the end of January 2025. All references to SafetyNet Attestation should be treated as legacy. The replacement is the Play Integrity API.

### Verdict Levels
| Verdict | Meaning | Bypass Difficulty |
|---------|---------|-------------------|
| **MEETS_BASIC_INTEGRITY** | App is running on a device that passes basic integrity checks | Lower assurance than device or strong integrity; validate server policy |
| **MEETS_DEVICE_INTEGRITY** | App is running on a Google-certified device with locked bootloader | Moderate - PlayIntegrityFork (Magisk module) can spoof device fingerprints |
| **MEETS_STRONG_INTEGRITY** | Hardware-backed attestation, secure boot chain, recent security patches on all partitions | Very Hard - requires genuinely certified, unmodified device. Software-only bypass not currently feasible. |

### Detection Signatures
```java
// Play Integrity API usage
import com.google.android.play.core.integrity.IntegrityManager
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.IntegrityTokenResponse
import com.google.android.play.core.integrity.StandardIntegrityManager

// Common integration patterns
IntegrityManagerFactory.create(context)
integrityManager.requestIntegrityToken(request)
StandardIntegrityManager.PrepareIntegrityTokenRequest
```

### Assessment Approach
1. **Identify**: Search for Play Integrity imports and API calls in decompiled source
2. **Determine verdict level**: Check what verdict the server expects (MEETS_BASIC_INTEGRITY vs MEETS_DEVICE_INTEGRITY vs MEETS_STRONG_INTEGRITY)
3. **Server-side vs client-side**: If verdict is only checked client-side → bypassable. If server validates the token → much stronger.
4. **Document**: Play Integrity with server-side strong-verdict verification is a strong positive finding. Client-only handling of basic verdicts is weak.

### Testing Tools
- **Magisk + Zygisk + DenyList**: Hide root from Play Integrity basic checks
- **PlayIntegrityFork** (Magisk module): Spoof device fingerprints for DEVICE_INTEGRITY verdict
- **For STRONG_INTEGRITY**: Requires an unrooted, unmodified, Google-certified device - use a dedicated test device
