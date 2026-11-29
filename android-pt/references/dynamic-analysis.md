# Dynamic Analysis Reference

## Table of Contents
1. [Frida Script Generation Methodology](#frida-script-generation-methodology)
2. [Frida Scripting Patterns](#frida-scripting-patterns)
3. [Objection Workflows](#objection-workflows)
4. [Traffic Interception](#traffic-interception)
5. [Runtime Analysis Techniques](#runtime-analysis-techniques)
6. [Android 14/15/16 Considerations](#android-141516-considerations)
7. [Troubleshooting](#troubleshooting)
8. [Cross-app provider validation](#cross-app-provider-validation)

---

## Frida Script Generation Methodology

### The Analysis-First Approach

Never generate a Frida script without first understanding the target code. Follow this process:

#### Step 1: Identify the Target
From the decompiled source, identify:
- **Exact class name** (fully qualified, e.g., `com.example.app.security.RootDetector`)
- **Exact method signature** (name, parameter types, return type)
- **Overloaded methods** (same name, different params - Frida needs `.overload()`)
- **Static vs instance** methods (affects hook syntax)
- **Call site** (where is this method called from? what happens with the result?)
- **Kotlin-specific**: companion object methods, extension functions, coroutines (suspend functions compile to methods with `Continuation` parameter)

#### Step 2: Understand the Call Chain
Map the execution flow:
```
Activity.onCreate()
  -> SecurityManager.initialize()
    -> RootDetector.isDeviceRooted()      <-- Target
      -> checkSuBinary()                  <-- Sub-target
      -> checkBuildTags()                 <-- Sub-target
    -> if rooted -> finish() / show dialog
```

Decide where to hook: at the top-level check, or at individual sub-checks?
- **Top-level hook**: Simpler, but you lose visibility into what specific checks exist
- **Sub-check hooks**: More complex, but gives granular control and better evidence

#### Step 3: Determine Hook Strategy
| Scenario | Strategy |
|----------|----------|
| Boolean check method | Hook and replace return value |
| Void method that kills the app | Hook and prevent execution |
| Method with side effects you need | Hook `onEnter` to log args, let it run |
| Exception-based detection | Hook and suppress the exception |
| Native method | Hook the native function via `Interceptor.attach` |
| Kotlin suspend function | Hook with extra `Continuation` parameter in overload |
| Kotlin companion object | Use `ClassName$Companion` as the class name |

#### Step 4: Generate the Script
Apply the patterns from the next section. Every generated script must include:
- Comment header explaining what it does and why
- Error handling (try/catch around each hook)
- Logging to confirm the hook is active
- Verification logic (how to confirm it works)

#### Step 5: Verify
After running the script, verify:
- Frida console shows the hook was attached (no errors)
- The target behavior changed as expected
- No crash or unexpected side effects
- The app remains functional for further testing

---

## Frida Scripting Patterns

### Pattern 1: Method Return Value Override
Use when: A method returns a boolean/value that gates a security check.

```javascript
// Target: com.example.security.RootChecker.isRooted() -> boolean
// Reason: Method checks for su binary and build tags, returns true on rooted devices
// Effect: Forces return value to false, bypassing root detection

Java.perform(function() {
    try {
        var RootChecker = Java.use("com.example.security.RootChecker");

        RootChecker.isRooted.implementation = function() {
            console.log("[*] RootChecker.isRooted() called - returning false");
            return false;
        };

        console.log("[+] Root detection bypass hooked successfully");
    } catch(e) {
        console.log("[-] Error hooking RootChecker: " + e.message);
    }
});
```

### Pattern 2: Overloaded Method Hook
Use when: The target method has multiple overloads.

```javascript
// Target: com.example.net.PinManager.verify(String, Certificate[])
// Note: There's also verify(String) - must use .overload() to target the right one

Java.perform(function() {
    var PinManager = Java.use("com.example.net.PinManager");

    // Hook the 2-parameter overload
    PinManager.verify.overload("java.lang.String", "[Ljava.security.cert.Certificate;")
        .implementation = function(hostname, chain) {
            console.log("[*] Pin verification for: " + hostname);
            console.log("[*] Certificate chain length: " + chain.length);
            // Skip verification - return without throwing
            return;
        };
});
```

### Pattern 3: Constructor Hook
Use when: Security initialization happens in the constructor.

```javascript
// Target: com.example.security.SecurityConfig constructor
// Reason: Sets security flags during initialization

Java.perform(function() {
    var SecurityConfig = Java.use("com.example.security.SecurityConfig");

    SecurityConfig.$init.overload("android.content.Context").implementation = function(ctx) {
        console.log("[*] SecurityConfig constructor called");
        // Call original constructor
        this.$init(ctx);
        // Override security flags after init
        this.enableRootDetection.value = false;
        this.enablePinning.value = false;
        console.log("[+] Security flags disabled after construction");
    };
});
```

### Pattern 4: Native Function Hook
Use when: Security checks are implemented in native code (.so libraries).

```javascript
// Target: libsecurity.so -> Java_com_example_security_NativeCheck_verify
// Reason: Root detection logic is in native layer, Java hooks won't reach it

Interceptor.attach(Module.findExportByName("libsecurity.so",
    "Java_com_example_security_NativeCheck_verify"), {

    onEnter: function(args) {
        console.log("[*] Native verify() called");
        // args[0] = JNIEnv*, args[1] = jobject (this)
        // args[2+] = actual method parameters
    },
    onLeave: function(retval) {
        console.log("[*] Native verify() returned: " + retval);
        // Override return value (0 = false for jboolean)
        retval.replace(0);
        console.log("[+] Native return value overridden to 0 (false)");
    }
});
```

### Pattern 5: Exception Suppression
Use when: Security check throws an exception to signal failure.

```javascript
// Target: com.example.security.IntegrityCheck.validate()
// Behavior: Throws SecurityException when tampering detected
// Strategy: Wrap in try/catch, swallow the exception

Java.perform(function() {
    var IntegrityCheck = Java.use("com.example.security.IntegrityCheck");

    IntegrityCheck.validate.implementation = function() {
        try {
            this.validate();
            console.log("[*] Integrity check passed normally");
        } catch(e) {
            console.log("[*] Integrity check threw: " + e.message);
            console.log("[+] Exception suppressed - continuing execution");
        }
    };
});
```

### Pattern 6: Class Enumeration (Discovery)
Use when: Obfuscation makes it hard to find the right class.

```javascript
// Enumerate all loaded classes matching a pattern
Java.perform(function() {
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            if (className.includes("security") || className.includes("root") ||
                className.includes("Safety") || className.includes("Integrity") ||
                className.includes("detect") || className.includes("check")) {
                console.log("[*] Interesting class: " + className);
            }
        },
        onComplete: function() {
            console.log("[*] Class enumeration complete");
        }
    });
});
```

### Pattern 7: Method Tracing
Use when: You need to understand what methods a class calls at runtime.

```javascript
// Trace all method calls on a specific class
Java.perform(function() {
    var targetClass = Java.use("com.example.security.SecurityManager");
    var methods = targetClass.class.getDeclaredMethods();

    methods.forEach(function(method) {
        var methodName = method.getName();
        var overloadCount = targetClass[methodName].overloads.length;

        targetClass[methodName].overloads.forEach(function(overload) {
            overload.implementation = function() {
                console.log("[TRACE] " + methodName + "(" +
                    Array.from(arguments).join(", ") + ")");
                return this[methodName].apply(this, arguments);
            };
        });
    });
});
```

### Pattern 8: Dynamic Class Loading Hook
Use when: App loads classes dynamically (DexGuard, runtime decryption).

```javascript
// Hook DexClassLoader to see what's being loaded at runtime
Java.perform(function() {
    var DexClassLoader = Java.use("dalvik.system.DexClassLoader");

    DexClassLoader.$init.overload("java.lang.String", "java.lang.String",
        "java.lang.String", "java.lang.ClassLoader")
        .implementation = function(dexPath, optDir, libPath, parent) {
            console.log("[*] DexClassLoader loading: " + dexPath);
            this.$init(dexPath, optDir, libPath, parent);
        };

    // Android 8+ InMemoryDexClassLoader
    try {
        var InMemoryDexClassLoader = Java.use("dalvik.system.InMemoryDexClassLoader");
        InMemoryDexClassLoader.$init.overload("java.nio.ByteBuffer", "java.lang.ClassLoader")
            .implementation = function(buffer, parent) {
                console.log("[*] InMemoryDexClassLoader: buffer size=" + buffer.capacity());
                this.$init(buffer, parent);
            };
    } catch(e) {}
});
```

### Pattern 9: Kotlin Companion Object Hook
Use when: The target method is in a Kotlin companion object.

```javascript
// Kotlin: class SecurityUtils { companion object { fun isRooted(): Boolean } }
// Compiles to: SecurityUtils$Companion.isRooted()
Java.perform(function() {
    try {
        var Companion = Java.use("com.example.SecurityUtils$Companion");
        Companion.isRooted.implementation = function() {
            console.log("[*] SecurityUtils.Companion.isRooted() -> false");
            return false;
        };
    } catch(e) {
        // Try the static method on the class directly
        var SecurityUtils = Java.use("com.example.SecurityUtils");
        SecurityUtils.isRooted.implementation = function() {
            console.log("[*] SecurityUtils.isRooted() -> false");
            return false;
        };
    }
});
```

### Pattern 10: Kotlin Coroutine / Suspend Function Hook
Use when: The target is a Kotlin suspend function (compiled with Continuation parameter).

```javascript
// Kotlin: suspend fun fetchToken(): String
// Compiles to: fetchToken(Continuation) -> Object
Java.perform(function() {
    var ApiClient = Java.use("com.example.api.ApiClient");

    // Suspend functions have an extra Continuation parameter
    ApiClient.fetchToken.overload("kotlin.coroutines.Continuation")
        .implementation = function(continuation) {
            console.log("[*] fetchToken() called");
            var result = this.fetchToken(continuation);
            console.log("[*] fetchToken() returned: " + result);
            return result;
        };
});
```

---

## Objection Workflows

Objection is a runtime mobile exploration toolkit built on Frida.

### Quick Assessment Commands
```bash
# Start objection session
objection -g com.example.app explore

# Disable SSL pinning
android sslpinning disable

# Disable root detection
android root disable

# List activities
android hooking list activities

# List services
android hooking list services

# List broadcast receivers
android hooking list receivers

# Search for classes
android hooking search classes security
android hooking search classes root
android hooking search classes pinning

# Search for methods in a class
android hooking search methods com.example.security.RootChecker

# Watch a method (log calls without modifying behavior)
android hooking watch class_method com.example.security.RootChecker.isRooted --dump-args --dump-return

# Set a method return value
android hooking set return_value com.example.security.RootChecker.isRooted false

# Dump Keystore
android keystore list

# Explore filesystem
env
ls /data/data/com.example.app/shared_prefs/

# Dump SharedPreferences
android hooking watch class android.app.SharedPreferencesImpl
```

### When to Use Objection vs Custom Frida
- **Objection**: Quick exploration, generic bypasses, initial reconnaissance
- **Custom Frida**: Targeted hooks for specific implementations, complex bypasses, evidence collection

---

## Traffic Interception

### Setup with mitmproxy
```bash
# 1. Start mitmproxy
mitmproxy --mode regular --listen-port 8080

# 2. Configure device proxy
# Settings -> Wi-Fi -> [network] -> Proxy -> Manual
# Host: <your-IP>, Port: 8080

# 3. Install CA cert on device
# Navigate to http://mitm.it on device browser
# Download and install the Android cert
# For Android 7+: cert must be in system store or app must trust user CAs
```

### For Android 7+ (Nougat and above)
Apps by default don't trust user-installed CAs. Options:
1. **Network Security Config** allows user CAs (if `<trust-anchors>` includes user)
2. **Repackage the APK** with modified network security config
3. **Magisk module** (e.g., MagiskTrustUserCerts) to move user CAs to system store
4. **Frida hook** to bypass the check (see bypass-techniques.md)

### Key Traffic Analysis Points
- Authentication flows (token issuance, refresh, storage)
- API endpoint discovery (base URLs, versioning, hidden endpoints)
- Data in transit (PII, sensitive data, encryption quality)
- Authorization checks (IDOR, privilege escalation)
- Session management (token format, expiry, rotation)
- Error responses (information disclosure, stack traces)

### Automated Capture with mitmproxy Scripts
```python
# Save to mitmdump for later analysis
# mitmdump -w capture.flow --set flow_detail=3

# Filter by domain
# mitmdump -w capture.flow "~d api.example.com"
```

---

## Runtime Analysis Techniques

### Memory Dumping
```javascript
// Dump a string field from an object at runtime
Java.perform(function() {
    Java.choose("com.example.app.model.User", {
        onMatch: function(instance) {
            console.log("[*] Found User instance:");
            console.log("    username: " + instance.username.value);
            console.log("    token: " + instance.authToken.value);
        },
        onComplete: function() {
            console.log("[*] Search complete");
        }
    });
});
```

### Crypto Key Extraction
```javascript
// Hook SecretKeySpec to capture AES keys
Java.perform(function() {
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");

    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function(key, algo) {
        console.log("[*] SecretKeySpec created:");
        console.log("    Algorithm: " + algo);
        console.log("    Key (hex): " + bytesToHex(key));
        return this.$init(key, algo);
    };
});

function bytesToHex(bytes) {
    var hex = [];
    for (var i = 0; i < bytes.length; i++) {
        hex.push(('0' + (bytes[i] & 0xFF).toString(16)).slice(-2));
    }
    return hex.join('');
}
```

### SQLite Query Monitoring
```javascript
// Hook SQLite queries to see database operations
Java.perform(function() {
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");

    SQLiteDatabase.rawQuery.overload("java.lang.String", "[Ljava.lang.String;")
        .implementation = function(sql, args) {
            console.log("[SQL] " + sql);
            if (args) {
                console.log("[SQL] Args: " + args.join(", "));
            }
            return this.rawQuery(sql, args);
        };
});
```

### Credential Manager / Passkey Monitoring
```javascript
// Monitor Credential Manager API calls (Android 14+)
Java.perform(function() {
    try {
        var CredentialManager = Java.use("androidx.credentials.CredentialManager");
        // Hook getCredential to monitor authentication flows
        Java.enumerateLoadedClasses({
            onMatch: function(className) {
                if (className.includes("credential") || className.includes("Credential")) {
                    console.log("[*] Credential class: " + className);
                }
            },
            onComplete: function() {}
        });
    } catch(e) {
        console.log("[-] CredentialManager not found");
    }
});
```

---

## Android 14/15/16 Considerations

### Frida Compatibility (Frida 17.x)
- **Frida 17.6+** is the maintained project baseline for Android 15/16 work; use the latest compatible 17.x release (Android 16 support first arrived in Frida 17.1.4)
- Match frida-server/Gadget to the Frida core version reported by `frida --version`;
  `frida-tools` has a separate package version.
- Frida 17.x contains continuing Android ART, Zygote, system-server, SELinux, and arm64 stability work; consult the official release notes for version-specific fixes

### 16KB Page Size (Android 15+)
Starting November 2025, all new Play Store apps targeting Android 15+ must use 16KB-aligned ELF segments:
- **Frida Gadget**: Ensure the injected `frida-gadget.so` is 16KB-aligned, or it will crash on newer devices
- **Custom .so injection**: All injected native libraries must comply with 16KB alignment
- **Impact on repackaging**: When inserting native libraries into APKs for repackaging, verify alignment

### Dynamic Code Loading (Android 14+)
- All dynamically-loaded files (DEX, JAR) must be marked **read-only** or the system throws an exception
- Writable DEX/JAR payloads will fail on API 34+
- Impact: code injection via DexClassLoader is harder

### PendingIntent Restrictions (Android 14+)
- Mutable PendingIntents with implicit intents throw an exception on API 34+
- Must specify component or package - reduces PendingIntent hijacking attack surface
- Test older targetSdkVersion apps where this restriction doesn't apply

### Scoped Storage (Android 10+, fully enforced)
- Apps cannot broadly access the file system
- Media access requires granular per-type permissions
- External storage is sandboxed per-app
- Impact on data exfiltration testing: focus on app's own data directory

### Private Space (Android 15+)
- Separate encrypted profile for sensitive apps
- Similar isolation to work profiles
- Apps inside Private Space have a separate data directory

### Memory Tagging Extension (MTE) on ARMv9
- Hardware-based memory tagging on Pixel 8+ and other ARMv9 devices
- Tags memory allocations; CPU checks pointer-tag match on every load/store
- Makes heap exploitation significantly harder but not impossible (known bypasses via speculative execution side channels)

---

## Troubleshooting

### Common Frida Issues

| Problem | Cause | Solution |
|---------|-------|----------|
| "Failed to spawn" | Anti-debugging, process startup failure, or device/server mismatch | Inspect Frida/logcat output, verify client/server versions, then compare spawn with attach-after-launch |
| "Process crashed" | Hook conflicts with app logic | Hook fewer methods, check overload signatures |
| "ClassNotFoundException" | Class loaded dynamically | Wait for class load, use `Java.classFactory.loader` or hook ClassLoader |
| "Method not found" | Obfuscated name | Use `Java.enumerateLoadedClasses` to find real name |
| Script works then app crashes | Anti-hooking detection | Hook the detection first (see bypass-techniques.md) |
| "Unable to find module" | Native lib loaded later | Use `Module.load` callback or `Process.findModuleByName` in a polling loop |
| App crashes on Android 15/16 | Hook conflict, ART compatibility, or old Frida build | Minimize hooks and update both client and server to the same current Frida 17.x release |
| Gadget crash on Android 15+ | 16KB page alignment | Rebuild Gadget .so with 16KB-aligned ELF segments |
| "gum_mprotect" abort | libc read-only mappings on AVDs | Update to latest Frida 17.x, or use real device instead of AVD |
| `APT_EVENT ready`/`hit` followed by a JNI abort | Java hook or ART incompatibility, not evidence of app impact | Repeat the same action on the uninstrumented APK; preserve logcat/tombstone, stop the hook, and use an independently tested emulator image or ADB-only proof |

On the tested Android API 37 x86_64 16 KB production emulator, Frida Gadget
17.18.0 loaded and emitted `ready`/`hit`, but observation hooks on both an
Activity lifecycle method and an app preference setter triggered invalid JNI
transition-frame aborts. The original APK survived the same deep-link action.
Treat this as a compatibility limitation of that specific test environment;
do not claim an observation hook is safe or a vulnerability is reproduced just
because it emitted `ready` or `hit`.

### Frida Server Setup
```bash
# Check device architecture
adb shell getprop ro.product.cpu.abi

# Download matching frida-server from GitHub releases
# https://github.com/frida/frida/releases
# Push to device (match the version reported by frida --version / Python frida)
adb push frida-server-VERSION-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"

# Verify connection
frida-ps -U
```

### Version Compatibility
- **Frida 17.6+ on Android 15/16**: Maintained project baseline; always prefer the latest compatible release and match client/server exactly.
- **Frida 17.x Gadget mode**: Ensure 16KB alignment for Android 15+ targets.
- **General rule**: Match `frida-server`/Gadget to the Frida core version
  (`frida --version` or `python -c 'import frida; print(frida.__version__)'`).
  The separate `frida-tools` Python package uses a different version scheme.
- **Anti-Frida apps**: Map the exact checks first. Use modified tooling only when explicitly authorized and after assessing provenance and operational risk.

### Frida with Gadget (no root required)
When root access isn't available:
1. Decompile APK with apktool
2. Insert `frida-gadget.so` into `lib/<arch>/` (ensure 16KB alignment on Android 15+)
3. Add `System.loadLibrary("frida-gadget")` to main Activity's smali
4. Repackage and sign the APK (use uber-apk-signer)
5. Connect with `frida -U Gadget`, or use `frida -H HOST:PORT -n Gadget`
   when the ADB server and Frida client are on opposite sides of WSL/Windows.

### Alternative Dynamic Analysis Tools
When Frida is detected or doesn't work:
| Tool | Approach | When to Use |
|------|----------|-------------|
| **objection** | Frida-based runtime exploration | Quick initial assessment |
| **LSPosed/Xposed** | ART method hooking via modules | Persistent modifications, less detectable |
| **undetected-frida** | Modified Frida builds | Apps with aggressive Frida detection |
| **Drozer** | IPC/Content Provider audit framework | Automated IPC vulnerability scanning |
| **MobSF** | Automated static + dynamic analysis | Quick automated scan before manual work |

## Cross-app provider validation

`adb shell content query` is a useful discovery check, but it is not sufficient
evidence of access by a third-party app: the shell command may call a privileged
external-provider API. For an exported provider finding, verify the manifest's
effective read permission, then run a small separate APK using
`ContentResolver.query` under its own app UID with no provider permission. Record
the package and distinct app UIDs, the query URI/projection, and only the minimal
result necessary to prove access (for example row count). Do not print PINs,
tokens, or other sensitive values into logcat. If a normal-app probe cannot be
run, keep the cross-app claim as `needs_dynamic` rather than promoting it from
an ADB shell result alone.
