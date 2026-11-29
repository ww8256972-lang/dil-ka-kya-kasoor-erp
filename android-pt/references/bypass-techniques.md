# Bypass Techniques Reference

## Table of Contents
1. [Bypass Methodology](#bypass-methodology)
2. [SSL Pinning Bypass](#ssl-pinning-bypass)
3. [Root Detection Bypass](#root-detection-bypass)
4. [Anti-Debugging Bypass](#anti-debugging-bypass)
5. [Anti-Hooking / Frida Detection Bypass](#anti-hooking-bypass)
6. [Integrity Check Bypass](#integrity-check-bypass)
7. [Emulator Detection Bypass](#emulator-detection-bypass)
8. [Biometric Authentication Bypass](#biometric-authentication-bypass)
9. [Play Integrity Bypass](#play-integrity-bypass)
10. [WebView Exploitation](#webview-exploitation)
11. [Intent-Based Attacks](#intent-based-attacks)

---

## Bypass Methodology

### Golden Rule
**Analyze first, bypass second.** Every bypass must be derived from the app's actual implementation. The steps are always:

1. **Identify** the protection mechanism (Phase 2 output)
2. **Locate** the exact code (class, method, line)
3. **Understand** the logic (what triggers detection, what happens when detected)
4. **Choose** the minimal bypass strategy
5. **Implement** the bypass with a targeted Frida script
6. **Verify** the bypass works without breaking other functionality
7. **Document** the technique and code location for the report

### Bypass Strategy Selection

| Implementation Type | Preferred Bypass |
|--------------------|-----------------|
| Java/Kotlin method returning boolean | Override return value |
| Java/Kotlin method throwing exception | Suppress exception |
| Java/Kotlin method calling `finish()` / `System.exit()` | Prevent the kill call |
| Native function check | `Interceptor.attach` on native export |
| Server-side validation | Cannot bypass client-side alone - document as strong control |
| Timing-based detection | Hook time functions or NOP the check |
| XML/Config-based (Network Security Config) | Repackage with modified config or Frida hook |

---

## SSL Pinning Bypass

### Strategy by Implementation Type

#### Network Security Config Pinning
**Analysis**: Check `res/xml/network_security_config.xml` for `<pin-set>` entries.
**Bypass approach**: This is the easiest to bypass - modify the XML and repackage, or use Frida to hook the config loader.

```javascript
// Hook TrustManagerImpl to accept any certificate
Java.perform(function() {
    // Android's internal TrustManager implementation
    try {
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchorChain,
            host, clientAuth, ocspData, tlsSctData) {
            console.log("[*] Bypassing TrustManagerImpl.verifyChain for: " + host);
            return untrustedChain;
        };
        console.log("[+] TrustManagerImpl bypass active");
    } catch(e) {
        console.log("[-] TrustManagerImpl not found: " + e.message);
    }
});
```

#### OkHttp CertificatePinner
**Analysis**: Search for `CertificatePinner` in decompiled source. Note the pinned domains and hash values.

```javascript
// Hook OkHttp CertificatePinner.check()
Java.perform(function() {
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        // OkHttp 3.x / 4.x
        CertificatePinner.check.overload("java.lang.String", "java.util.List")
            .implementation = function(hostname, peerCertificates) {
                console.log("[*] OkHttp pin check bypassed for: " + hostname);
                // Simply return without throwing
            };
        console.log("[+] OkHttp CertificatePinner bypass active");
    } catch(e) {
        console.log("[-] OkHttp CertificatePinner not found, trying alternatives...");
    }

    // Also try okhttp3.internal variant
    try {
        var CertPinnerInternal = Java.use("okhttp3.internal.tls.CertificateChainCleaner");
        // Hook if present
    } catch(e) {}
});
```

#### Custom TrustManager
**Analysis**: Find the custom `X509TrustManager` implementation. Read `checkServerTrusted()`.

```javascript
// Generic: hook all TrustManager implementations
Java.perform(function() {
    var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");

    // Create a trust-all TrustManager
    var TrustAllManager = Java.registerClass({
        name: "com.frida.TrustAllManager",
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    // Hook SSLContext.init to inject our TrustManager
    SSLContext.init.overload("[Ljavax.net.ssl.KeyManager;",
        "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom")
        .implementation = function(km, tm, sr) {
            console.log("[*] SSLContext.init intercepted - injecting trust-all TrustManager");
            var myTM = [TrustAllManager.$new()];
            this.init(km, myTM, sr);
        };
});
```

#### App-Specific Pinning (Custom Implementation)
When the app has its own certificate validation logic:
1. Find the validation method in decompiled source
2. Understand its signature and what "success" looks like
3. Hook that specific method

```javascript
// Example: App-specific pinning in com.example.net.CertValidator
// Method: validateCertificateChain(X509Certificate[] chain, String host) throws CertificateException
Java.perform(function() {
    var CertValidator = Java.use("com.example.net.CertValidator");

    CertValidator.validateCertificateChain.implementation = function(chain, host) {
        console.log("[*] Custom cert validation bypassed for: " + host);
        // Don't throw CertificateException - just return
    };
});
```

---

## Root Detection Bypass

### Strategy by Library

#### RootBeer
```javascript
Java.perform(function() {
    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");

    RootBeer.isRooted.implementation = function() {
        console.log("[*] RootBeer.isRooted() -> false");
        return false;
    };

    RootBeer.isRootedWithoutBusyBoxCheck.implementation = function() {
        console.log("[*] RootBeer.isRootedWithoutBusyBoxCheck() -> false");
        return false;
    };

    // Also hook individual checks for thoroughness
    var methods = ["detectRootManagementApps", "detectPotentiallyDangerousApps",
                   "detectTestKeys", "checkForBusyBoxBinary", "checkForSuBinary",
                   "checkSuExists", "checkForRWPaths", "checkForDangerousProps",
                   "checkForRootNative", "detectRootCloakingApps"];

    methods.forEach(function(methodName) {
        try {
            RootBeer[methodName].implementation = function() {
                console.log("[*] RootBeer." + methodName + "() -> false");
                return false;
            };
        } catch(e) {}
    });
});
```

#### Play Integrity API
Play Integrity involves server-side verification. Client-side bypass options:
1. Hook the response parsing to inject a "pass" result
2. Use **Magisk + Zygisk + DenyList** to hide root from the attestation
3. Use **PlayIntegrityFork** (Magisk module) to spoof device fingerprints for DEVICE_INTEGRITY verdict
4. For **STRONG_INTEGRITY**: software bypass is not currently feasible - use a dedicated unrooted test device
5. Document that server-side attestation with Strong verdict is a strong positive finding

```javascript
// Hook Play Integrity token request to intercept/log the flow
Java.perform(function() {
    try {
        // Hook the IntegrityTokenResponse to log what the app receives
        var IntegrityTokenResponse = Java.use("com.google.android.play.core.integrity.IntegrityTokenResponse");
        IntegrityTokenResponse.token.implementation = function() {
            var token = this.token();
            console.log("[*] Play Integrity token requested: " + token.substring(0, 50) + "...");
            // Token is a JWT - decode server-side
            // Client-side bypass requires modifying server response
            return token;
        };
    } catch(e) {
        console.log("[-] Play Integrity API not found: " + e.message);
    }
});
```

#### Custom Root Detection
Always derived from code analysis. The general pattern:

```javascript
// Template: adapt class/method names from decompiled source
Java.perform(function() {
    var detector = Java.use("FULLY.QUALIFIED.CLASS.NAME");

    // Hook the main check method
    detector.METHOD_NAME.implementation = function(/* match original params */) {
        console.log("[*] Custom root detection bypassed");
        return false; // or whatever "not rooted" value is
    };

    // If it uses Runtime.exec to check for "su"
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function(cmd) {
        if (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1) {
            console.log("[*] Blocked exec: " + cmd);
            throw Java.use("java.io.IOException").$new("not found");
        }
        return this.exec(cmd);
    };

    // If it checks file existence
    var File = Java.use("java.io.File");
    var suPaths = ["/system/xbin/su", "/system/bin/su", "/sbin/su",
                   "/data/local/bin/su", "/data/local/xbin/su"];

    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (suPaths.indexOf(path) !== -1) {
            console.log("[*] File.exists blocked for: " + path);
            return false;
        }
        return this.exists();
    };
});
```

---

## Anti-Debugging Bypass

```javascript
Java.perform(function() {
    // Bypass isDebuggerConnected
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        console.log("[*] isDebuggerConnected() -> false");
        return false;
    };

    // Bypass waitingForDebugger
    Debug.waitingForDebugger.implementation = function() {
        console.log("[*] waitingForDebugger() -> false");
        return false;
    };

    // Bypass FLAG_DEBUGGABLE check
    var ApplicationInfo = Java.use("android.content.pm.ApplicationInfo");
    // Hook getApplicationInfo if the app checks its own flags
});
```

### Native Anti-Debug (ptrace)
```javascript
// Hook ptrace to prevent anti-debug
Interceptor.attach(Module.findExportByName("libc.so", "ptrace"), {
    onEnter: function(args) {
        var request = args[0].toInt32();
        if (request === 0) { // PTRACE_TRACEME
            console.log("[*] ptrace(PTRACE_TRACEME) intercepted");
            this.bypassPtrace = true;
        }
    },
    onLeave: function(retval) {
        if (this.bypassPtrace) {
            retval.replace(0); // Success
            console.log("[+] ptrace bypass: returned success");
        }
    }
});

// Hook fopen for /proc/self/status checks
Interceptor.attach(Module.findExportByName("libc.so", "fopen"), {
    onEnter: function(args) {
        var path = args[0].readUtf8String();
        if (path && path.indexOf("/proc/") !== -1 && path.indexOf("status") !== -1) {
            console.log("[*] fopen on " + path + " - TracerPid will be masked");
            this.needsPatch = true;
        }
    }
});
```

---

## Anti-Hooking Bypass

### Frida Detection - Port Scan
```javascript
// Hook socket connection to prevent Frida port detection
Java.perform(function() {
    var Socket = Java.use("java.net.Socket");

    Socket.$init.overload("java.lang.String", "int").implementation = function(host, port) {
        if (port === 27042 || port === 27043) {
            console.log("[*] Blocked socket connection to Frida port: " + port);
            throw Java.use("java.net.ConnectException").$new("Connection refused");
        }
        return this.$init(host, port);
    };
});
```

### Frida Detection - /proc/self/maps Scan
```javascript
// Hook fgets to filter Frida-related lines from /proc/self/maps
var fgetsPtr = Module.findExportByName("libc.so", "fgets");
var fopenPtr = Module.findExportByName("libc.so", "fopen");
var isMapsFile = false;

Interceptor.attach(fopenPtr, {
    onEnter: function(args) {
        var path = args[0].readUtf8String();
        if (path && path.indexOf("/proc/self/maps") !== -1) {
            isMapsFile = true;
        }
    },
    onLeave: function(retval) {
        isMapsFile = false;
    }
});

Interceptor.attach(fgetsPtr, {
    onLeave: function(retval) {
        if (retval.isNull()) return;
        try {
            var line = retval.readUtf8String();
            if (line && (line.indexOf("frida") !== -1 || line.indexOf("gadget") !== -1 ||
                         line.indexOf("LIBFRIDA") !== -1)) {
                retval.writeUtf8String("");
                console.log("[*] Filtered Frida entry from maps");
            }
        } catch(e) {}
    }
});
```

### Frida Detection - String Scanning
```javascript
// Hook strstr to hide Frida strings in memory
Interceptor.attach(Module.findExportByName("libc.so", "strstr"), {
    onEnter: function(args) {
        this.haystack = args[0];
        try {
            this.needle = args[1].readUtf8String();
        } catch(e) {
            this.needle = null;
        }
    },
    onLeave: function(retval) {
        if (this.needle && (this.needle.indexOf("frida") !== -1 ||
            this.needle.indexOf("LIBFRIDA") !== -1 ||
            this.needle.indexOf("gadget") !== -1)) {
            retval.replace(ptr(0)); // Not found
            console.log("[*] Hid Frida string from strstr: " + this.needle);
        }
    }
});
```

### Frida Detection - Thread Name Scanning
```javascript
// Frida 17.x creates threads with identifiable names
// Hook pthread_getname_np or read /proc/self/task/*/comm
Interceptor.attach(Module.findExportByName("libc.so", "pthread_getname_np"), {
    onLeave: function(retval) {
        // If the thread name contains frida-related strings, mask it
    }
});
```

### Xposed/LSPosed Detection
```javascript
Java.perform(function() {
    // Hide Xposed/LSPosed from stack trace inspection
    var Throwable = Java.use("java.lang.Throwable");

    Throwable.getStackTrace.implementation = function() {
        var stack = this.getStackTrace();
        var filtered = [];
        for (var i = 0; i < stack.length; i++) {
            var className = stack[i].getClassName();
            if (className.indexOf("xposed") === -1 &&
                className.indexOf("XposedBridge") === -1 &&
                className.indexOf("lsposed") === -1) {
                filtered.push(stack[i]);
            }
        }
        return filtered;
    };
});
```

---

## Integrity Check Bypass

### Signature Verification Bypass
```javascript
Java.perform(function() {
    var PackageManager = Java.use("android.app.ApplicationPackageManager");

    // Hook getPackageInfo to return original signature
    PackageManager.getPackageInfo.overload("java.lang.String", "int")
        .implementation = function(packageName, flags) {
            // If checking for signatures (flag 0x40 = GET_SIGNATURES)
            if ((flags & 0x40) !== 0) {
                console.log("[*] getPackageInfo with GET_SIGNATURES for: " + packageName);
            }
            return this.getPackageInfo(packageName, flags);
            // Note: to fully bypass, you'd need to patch the signature
            // comparison, not the retrieval. Find where the hash is compared.
        };
});
```

### DEX Checksum Bypass
```javascript
Java.perform(function() {
    var ZipEntry = Java.use("java.util.zip.ZipEntry");

    ZipEntry.getCrc.implementation = function() {
        var name = this.getName();
        if (name.indexOf("classes") !== -1 && name.indexOf(".dex") !== -1) {
            console.log("[*] CRC check on: " + name + " - returning expected value");
            // Return the original CRC if known, or hook the comparison instead
        }
        return this.getCrc();
    };
});
```

---

## Emulator Detection Bypass

```javascript
Java.perform(function() {
    var Build = Java.use("android.os.Build");

    // Override build properties to mimic a real device
    Build.FINGERPRINT.value = "google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys";
    Build.MODEL.value = "Pixel 2";
    Build.MANUFACTURER.value = "Google";
    Build.BRAND.value = "google";
    Build.PRODUCT.value = "walleye";
    Build.HARDWARE.value = "walleye";

    console.log("[+] Build properties spoofed to Pixel 2");

    // Hook TelephonyManager
    var TelephonyManager = Java.use("android.telephony.TelephonyManager");
    TelephonyManager.getDeviceId.overload().implementation = function() {
        return "352099001761481"; // Realistic IMEI
    };
    TelephonyManager.getNetworkOperatorName.implementation = function() {
        return "T-Mobile";
    };

    // Block emulator file checks
    var File = Java.use("java.io.File");
    var emuPaths = ["/dev/socket/qemud", "/dev/qemu_pipe",
                    "/system/lib/libc_malloc_debug_qemu.so"];

    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (emuPaths.indexOf(path) !== -1) {
            console.log("[*] Blocked emulator file check: " + path);
            return false;
        }
        return this.exists();
    };
});
```

---

## Biometric Authentication Bypass

### Event-Based (Callback Only) - Bypassable
If the app only uses `BiometricPrompt` callbacks without `CryptoObject`:

```javascript
Java.perform(function() {
    var BiometricPrompt = Java.use("androidx.biometric.BiometricPrompt");
    var AuthResult = Java.use("androidx.biometric.BiometricPrompt$AuthenticationResult");

    // Trigger the success callback directly
    Java.choose("androidx.biometric.BiometricPrompt$AuthenticationCallback", {
        onMatch: function(instance) {
            console.log("[*] Found BiometricPrompt callback - triggering success");
            instance.onAuthenticationSucceeded(AuthResult.$new(null));
        },
        onComplete: function() {}
    });
});
```

### Crypto-Based (CryptoObject) - Harder to Bypass
If biometric auth is tied to a `CryptoObject` from Android Keystore, the crypto operation requires actual biometric auth. This is a strong implementation - document it as a positive finding.

---

## Play Integrity Bypass

> **SafetyNet Attestation was fully discontinued at the end of January 2025.** Apps should use Play Integrity API.

### Verdict Bypass Strategies

| Verdict Level | Bypass Approach | Success Rate |
|--------------|----------------|--------------|
| MEETS_BASIC_INTEGRITY | Root concealment and environment spoofing may affect client/device signals | Environment-dependent; validate current behavior |
| MEETS_DEVICE_INTEGRITY | Device-integrity spoofing modules may affect some environments | Environment-dependent; server policy still controls impact |
| MEETS_STRONG_INTEGRITY | No known software bypass - requires unmodified certified device | N/A |

### Client-Side Check Bypass
If the app checks the verdict client-side (without server verification):

```javascript
// Hook the verdict parsing
Java.perform(function() {
    try {
        // Look for the class that handles the integrity response
        // Common pattern: app decodes the JWT and checks deviceIntegrity field
        Java.enumerateLoadedClasses({
            onMatch: function(className) {
                if (className.includes("Integrity") || className.includes("integrity")) {
                    console.log("[*] Integrity-related class: " + className);
                }
            },
            onComplete: function() {}
        });
    } catch(e) {}
});
```

### Server-Side Check
When the server validates the integrity token, client-side bypass alone is insufficient. Document this as a **strong resilience control**. Testing options:
1. Use Magisk + PlayIntegrityFork on a real device to pass DEVICE_INTEGRITY
2. For STRONG_INTEGRITY, use a dedicated unrooted test device
3. Test other app functionality independently of integrity checks

---

## WebView Exploitation

### JavaScript Bridge RCE (addJavascriptInterface)
When `setJavaScriptEnabled(true)` + `addJavascriptInterface()` is used on Android < API 17, or when the interface exposes dangerous methods:

```javascript
// Identify WebView interfaces
Java.perform(function() {
    var WebView = Java.use("android.webkit.WebView");

    WebView.addJavascriptInterface.implementation = function(obj, name) {
        console.log("[*] addJavascriptInterface: name=" + name + " class=" + obj.getClass().getName());
        // List methods on the exposed object
        var methods = obj.getClass().getMethods();
        for (var i = 0; i < methods.length; i++) {
            console.log("    Method: " + methods[i].getName());
        }
        return this.addJavascriptInterface(obj, name);
    };

    WebView.loadUrl.overload("java.lang.String").implementation = function(url) {
        console.log("[*] WebView.loadUrl: " + url);
        return this.loadUrl(url);
    };
});
```

### file:// Scheme Access
If WebView allows file access (`setAllowFileAccess(true)` - default on API < 30):
```javascript
// Check WebView settings
Java.perform(function() {
    var WebSettings = Java.use("android.webkit.WebSettings");

    WebSettings.setAllowFileAccess.implementation = function(allow) {
        console.log("[*] WebView setAllowFileAccess: " + allow);
        return this.setAllowFileAccess(allow);
    };

    WebSettings.setAllowFileAccessFromFileURLs.implementation = function(allow) {
        console.log("[*] WebView setAllowFileAccessFromFileURLs: " + allow);
        return this.setAllowFileAccessFromFileURLs(allow);
    };

    WebSettings.setAllowUniversalAccessFromFileURLs.implementation = function(allow) {
        console.log("[*] WebView setAllowUniversalAccessFromFileURLs: " + allow);
        return this.setAllowUniversalAccessFromFileURLs(allow);
    };
});
```

### WebView SSL Error Handling
If the app overrides `onReceivedSslError` and calls `handler.proceed()`, it accepts invalid certificates in WebViews:
```javascript
Java.perform(function() {
    var WebViewClient = Java.use("android.webkit.WebViewClient");

    WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
        console.log("[*] WebView SSL error: " + error.toString());
        console.log("[*] URL: " + error.getUrl());
        // Check if app calls handler.proceed() (insecure) or handler.cancel() (secure)
        this.onReceivedSslError(view, handler, error);
    };
});
```

---

## Intent-Based Attacks

### Intent Redirection
When an exported component reads an Intent from extras and forwards it:
```java
// Vulnerable pattern (decompiled):
Intent redirect = getIntent().getParcelableExtra("next_intent");
startActivity(redirect);  // Attacker controls the destination
```

Testing with adb:
```bash
# Launch with crafted intent that redirects to internal component
adb shell am start -n com.target.app/.VulnerableActivity \
    --es "next_intent" "intent:#Intent;component=com.target.app/.InternalSecretActivity;end"
```

### PendingIntent Hijacking (API < 34)
On Android < 14, mutable PendingIntents with implicit intents can be intercepted:
```javascript
// Monitor PendingIntent creation
Java.perform(function() {
    var PendingIntent = Java.use("android.app.PendingIntent");

    PendingIntent.getActivity.overload("android.content.Context", "int",
        "android.content.Intent", "int")
        .implementation = function(ctx, requestCode, intent, flags) {
            var isMutable = (flags & 0x02000000) !== 0; // FLAG_MUTABLE
            var component = intent.getComponent();
            console.log("[*] PendingIntent.getActivity:");
            console.log("    Intent: " + intent.toString());
            console.log("    Mutable: " + isMutable);
            console.log("    Component: " + (component ? component.toString() : "IMPLICIT"));
            if (isMutable && !component) {
                console.log("[!] VULNERABLE: Mutable PendingIntent with implicit intent");
            }
            return this.getActivity(ctx, requestCode, intent, flags);
        };
});
```

### Deep Link Hijacking
Test if custom scheme deep links can be intercepted by a malicious app:
```bash
# List all deep link handlers
adb shell dumpsys package | grep -A5 "scheme"

# Test a deep link
adb shell am start -a android.intent.action.VIEW -d "myapp://callback?token=test123"
```

### Tapjacking / Overlay Attack Testing
Check if sensitive screens are protected against overlay attacks:
```javascript
Java.perform(function() {
    var View = Java.use("android.view.View");

    View.setFilterTouchesWhenObscured.implementation = function(filter) {
        console.log("[*] setFilterTouchesWhenObscured: " + filter);
        return this.setFilterTouchesWhenObscured(filter);
    };
});
```

If `filterTouchesWhenObscured` is never called on sensitive screens (login, payment, permission grant), the app may be vulnerable to tapjacking.

---

## MASVS Resilience Mappings

| Bypass Category | MASVS Control | Notes |
|----------------|---------------|-------|
| Root detection bypass | MASVS-RESILIENCE-1 | Validate platform integrity |
| Anti-debugging bypass | MASVS-RESILIENCE-4 | Anti-dynamic analysis |
| File integrity bypass | MASVS-RESILIENCE-2 | Anti-tampering |
| Reverse engineering resistance | MASVS-RESILIENCE-3 | Anti-static analysis |
| SSL pinning bypass | MASVS-NETWORK-2 | Identity pinning control |
| Emulator detection bypass | MASVS-RESILIENCE-4 | Anti-dynamic analysis |
| Hooking framework detection | MASVS-RESILIENCE-4 | Anti-dynamic analysis |
| Play Integrity bypass | MASVS-RESILIENCE-1 | Platform integrity validation |
| WebView exploitation | MASVS-PLATFORM-2 | Secure WebView configuration |
| Intent-based attacks | MASVS-PLATFORM-1 | Secure IPC mechanisms |
| Biometric bypass | MASVS-AUTH-2 | Local authentication security |
| Tapjacking | MASVS-PLATFORM-3 | Secure user interface |
