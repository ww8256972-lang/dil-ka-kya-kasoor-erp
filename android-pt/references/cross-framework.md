# Cross-Framework Analysis Reference (Flutter, React Native, Xamarin, Unity)

## Table of Contents
1. [Framework Detection](#framework-detection)
2. [Flutter Analysis](#flutter-analysis)
3. [React Native Analysis](#react-native-analysis)
4. [Xamarin / .NET MAUI Analysis](#xamarin--net-maui-analysis)
5. [Unity Analysis](#unity-analysis)
6. [Framework-Specific Security Issues](#framework-specific-security-issues)

---

## Framework Detection

Before diving into analysis, identify the framework:

### Identification Checklist
```bash
# After decompiling with apktool:

# Flutter indicators
ls apktool-output/lib/arm64-v8a/libflutter.so    # Flutter engine
ls apktool-output/lib/arm64-v8a/libapp.so         # Dart compiled code
ls apktool-output/assets/flutter_assets/           # Flutter assets directory

# React Native indicators
ls apktool-output/assets/index.android.bundle      # RN JS bundle (text or Hermes bytecode)
ls apktool-output/lib/arm64-v8a/libhermes.so       # Hermes engine
ls apktool-output/lib/arm64-v8a/libreactnativejni.so  # React Native JNI bridge
grep -r "com.facebook.react" apktool-output/       # RN package references

# Check bundle type for React Native
file apktool-output/assets/index.android.bundle
# "Hermes JavaScript bytecode" -> compiled Hermes
# "ASCII text" / "UTF-8 text" -> plain JS bundle (much easier to analyze)

# Xamarin / .NET MAUI indicators
ls apktool-output/assemblies/*.dll                 # .NET assemblies
ls apktool-output/assemblies/Xamarin.*.dll          # Xamarin libraries
ls apktool-output/assemblies/Microsoft.Maui.*.dll   # .NET MAUI libraries

# Unity indicators
ls apktool-output/lib/arm64-v8a/libil2cpp.so       # Unity IL2CPP backend
ls apktool-output/assets/bin/Data/Managed/*.dll     # Unity Mono backend
ls apktool-output/assets/bin/Data/Managed/Assembly-CSharp.dll  # Game/app code
```

### Impact on Assessment
| Framework | Static Analysis | Dynamic Analysis | Main Challenge |
|-----------|----------------|-----------------|----------------|
| Native Java/Kotlin | Full decompilation via jadx | Standard Frida Java hooks | Obfuscation (ProGuard/R8) |
| Flutter | No standard decompilation; need reFlutter + Ghidra | Frida native hooks on libapp.so | Dart AOT snapshot is compiled native code |
| React Native (JS) | Read/beautify the JS bundle directly | Hook via Java bridge or JS injection | Minification, obfuscation |
| React Native (Hermes) | hermes-dec for pseudo-code decompilation | Hermes runtime hooking or JS injection | Bytecode format, no direct JS source |
| Xamarin / .NET MAUI | ILSpy/dnSpy for DLL decompilation | Frida on Mono runtime or Java bridge | Mono runtime internals |
| Unity (IL2CPP) | Il2CppDumper + Ghidra | Frida native hooks on libil2cpp.so | C# compiled to native C++ |
| Unity (Mono) | ILSpy/dnSpy for managed DLLs | Frida on Mono runtime | .NET IL is easy to read but may be obfuscated |

---

## Flutter Analysis

Flutter apps compile Dart code to native ARM code (AOT), stored in `libapp.so`. This makes traditional decompilation much harder than Java/Kotlin apps.

### Analysis Toolchain
| Tool | Purpose | Install |
|------|---------|---------|
| **reFlutter** | Patch Flutter engine to dump class/function info | `pip3 install reflutter` |
| **Ghidra** | Analyze libapp.so native code | Download from ghidra-sre.org |
| **Frida** | Hook native functions by offset | `pip3 install frida-tools` |
| **blutter** | Flutter/Dart AOT snapshot analyzer | github.com/aspect-project/blutter |

### Step 1: reFlutter - Dump Application Structure

```bash
# Patch the APK with reFlutter
reflutter target.apk
# Enter your proxy IP when prompted (for traffic interception)
# Output: release.RE.apk

# Sign the patched APK
java -jar uber-apk-signer.jar --allowResign -a release.RE.apk

# Install and run on device
adb install release.RE.apk

# Pull the dump file after running the app
adb shell "cat /data/data/<PACKAGE_NAME>/dump.dart" > dump.dart
```

The `dump.dart` file contains class names, function names, and their offsets in `libapp.so`. This is your map for further analysis.

**Important**: Starting from Flutter 3.24.0, the hardcoded proxy IP/port was removed from reFlutter's patch. You now need to configure the proxy directly on the device or use tools like TunProxy.

### Step 2: Get the Snapshot Instruction Offset

```bash
# Find _kDartIsolateSnapshotInstructions in libapp.so
readelf -Ws lib/arm64-v8a/libapp.so | grep kDartIsolateSnapshot
# Note the Value field - this is the base offset for function addresses in dump.dart
```

### Step 3: Analyze with Ghidra

1. Load `libapp.so` into Ghidra (AARCH64 processor)
2. Run auto-analysis
3. Use the `dump.dart` function offsets to navigate:
   - `_kDartIsolateSnapshotInstructions` + function_offset = actual address in Ghidra
4. Ghidra will show C-like decompiled output (not Dart, since it's compiled to native)
5. Focus on:
   - Network/HTTP-related functions (API calls, URL construction)
   - Authentication logic
   - Functions with security-related names from the dump

### Step 4: Traffic Interception for Flutter

Flutter apps do NOT respect system proxy settings by default and don't use the system certificate store. This means:
- Standard mitmproxy/Burp proxy won't work without patching
- reFlutter patches the engine to redirect traffic through your proxy
- Alternative: Use Frida to hook BoringSSL's `ssl_verify_peer_cert` in `libflutter.so`

```javascript
// Flutter SSL pinning bypass via Frida (architecture-specific!)
// This hooks BoringSSL's certificate verification inside libflutter.so
// The exact offset varies per Flutter version - find it with Ghidra

// Generic approach: search for ssl_crypto_x509_session_verify_cert_chain
var libflutter = Module.findBaseAddress("libflutter.so");
// Find the verification function by pattern scanning or known offset
// Then:
Interceptor.attach(libflutter.add(OFFSET_HERE), {
    onLeave: function(retval) {
        retval.replace(1); // Force verification success
        console.log("[+] Flutter SSL verification bypassed");
    }
});
```

**Note**: The SensePost blog (2025) documents a detailed Frida approach for bypassing Flutter SSL verification without reFlutter, by hooking `session_verify_cert_chain` in libflutter.so. The offset must be found per-version using Ghidra pattern matching.

### Step 5: Hooking Dart Functions with Frida

After identifying function offsets from `dump.dart`:
```javascript
// Hook a specific Dart function by offset
var libapp = Module.findBaseAddress("libapp.so");
var kDartSnapshotOffset = 0xc000; // From readelf
var targetFuncOffset = 0xc1a4;    // From dump.dart

var targetAddr = libapp.add(kDartSnapshotOffset + targetFuncOffset);

Interceptor.attach(targetAddr, {
    onEnter: function(args) {
        console.log("[*] Dart function called");
        // Dart uses a custom calling convention (X15 register for args on ARM64)
        // Reading Dart arguments requires understanding Dart's object layout
    },
    onLeave: function(retval) {
        console.log("[*] Dart function returned: " + retval);
    }
});
```

**Dart Argument Reading** (ARM64):
- Arguments are passed on a custom stack pointed to by register X15
- Each argument is a Dart object pointer
- String values require navigating the Dart string object layout
- This is significantly more complex than Java/JNI hooking

---

## React Native Analysis

React Native apps bundle their JavaScript logic into `assets/index.android.bundle`. Since React Native 0.70, Hermes bytecode is the default.

### Analysis Toolchain
| Tool | Purpose | Install |
|------|---------|---------|
| **hermes-dec** (P1sec) | Disassemble + decompile Hermes bytecode | `pip3 install hermes-dec` (or `uv tool install hermes-dec`) |
| **hbctool** | Disassemble + reassemble Hermes bytecode | `pip3 install hbctool` |
| **hermes_rs** | Rust-based disassembler with module extraction | github.com/Pilfer/hermes_rs |
| **js-beautify** | Beautify plain JS bundles | `npm install -g js-beautify` |

### Step 1: Identify Bundle Type
```bash
# Extract the bundle
unzip target.apk assets/index.android.bundle

# Check if it's Hermes bytecode or plain JS
file assets/index.android.bundle

# "Hermes JavaScript bytecode, version XX" → Hermes (proceed to Step 2a)
# "ASCII text" or "UTF-8 Unicode text" → Plain JS (proceed to Step 2b)
```

### Step 2a: Hermes Bytecode Analysis
```bash
# Disassemble with hermes-dec
hbc-disassembler assets/index.android.bundle output.hasm

# Decompile to pseudo-code
hbc-decompiler assets/index.android.bundle output.js

# Alternative: use hbctool for disassembly + reassembly capability
hbctool disasm assets/index.android.bundle ./hasm_output/
# This produces:
#   metadata.json - bundle metadata
#   string.json - all string constants
#   instructions.hasm - the full bytecode

# Reassemble after modifications:
hbctool asm ./hasm_output/ modified_bundle.bundle
```

**Key tip**: Search from the bottom of `string.json` or `instructions.hasm` - developer-added strings (API endpoints, feature flags, etc.) tend to be at the end, while framework strings are at the beginning.

### Step 2b: Plain JS Bundle Analysis
```bash
# Beautify the minified bundle
js-beautify assets/index.android.bundle > beautified.js

# Search for interesting patterns
grep -n "api\|endpoint\|token\|secret\|password\|base_url" beautified.js
grep -n "fetch\|axios\|XMLHttpRequest" beautified.js
```

### Step 3: Security-Relevant Searches

In both Hermes bytecode and plain JS, search for:
```
# API endpoints and configuration
"https://"
"api"
"endpoint"
"base_url"
"BASE_URL"

# Authentication
"token"
"auth"
"Bearer"
"refresh"
"login"
"password"

# Root/jailbreak detection (JailMonkey is the most common RN package)
"isJailBroken"
"JailMonkey"
"isRooted"
"canMockLocation"
"isOnExternalStorage"
"hookDetected"

# SSL pinning
"sha256/"
"CertificatePinner"
"ssl-pinning"
"TrustKit"

# Feature flags / premium checks
"isPremium"
"isSubscribed"
"featureEnabled"
```

### Step 4: React Native Traffic Interception

React Native apps (non-Hermes) often use JavaScript-based HTTP clients:
- `fetch()` API
- `axios` library
- `XMLHttpRequest`

These respect system proxy settings more reliably than Flutter, but SSL pinning may still be implemented via:
- Native TrustManager configuration (Java layer)
- `react-native-ssl-pinning` package
- TrustKit integration

**Bypass approaches**:
1. Frida hook on the Java TrustManager (same as standard Android apps)
2. Patch the JS bundle to remove pinning configuration
3. For Hermes: modify the bytecode with hbctool to NOP the pinning check

### Step 5: Dynamic Analysis via JS Injection

For React Native apps, you can inject JavaScript into the Hermes/JSC runtime:
```javascript
// Hook the CatalystInstanceImpl to inject JS at load time
Java.perform(function() {
    var CatalystInstanceImpl = Java.use("com.facebook.react.bridge.CatalystInstanceImpl");

    CatalystInstanceImpl.loadScriptFromAssets.implementation = function(assetManager, assetURL, loadSynchronously) {
        console.log("[*] RN loading script from: " + assetURL);
        // You can redirect to a modified bundle:
        // this.loadScriptFromFile("/data/local/tmp/modified_bundle", assetURL, loadSynchronously);
        this.loadScriptFromAssets(assetManager, assetURL, loadSynchronously);
    };
});
```

### Step 6: Patching Hermes Bytecode

For modifying app behavior at the bytecode level:
```bash
# 1. Disassemble
hbctool disasm index.android.bundle ./hasm/

# 2. Edit instructions.hasm
# Example: bypass a boolean check
# Find the function that returns the check result
# Replace its logic with a direct "true" or "false" return
# LoadConstTrue rX → LoadConstFalse rX  (or vice versa)

# 3. Reassemble
hbctool asm ./hasm/ index.android.bundle.patched

# 4. Replace in APK and repackage
cp index.android.bundle.patched apktool-output/assets/index.android.bundle
apktool b apktool-output -o modified.apk
java -jar uber-apk-signer.jar --allowResign -a modified.apk
```

---

## Framework-Specific Security Issues

### Flutter-Specific Issues
| Issue | Description | How to Test |
|-------|-------------|------------|
| No system proxy respect | Flutter's Dart HTTP client ignores system proxy | Try intercepting with proxy → if no traffic, it's Flutter |
| Custom Dart TLS implementation | Uses BoringSSL embedded in libflutter.so | Requires engine-level hooking or reFlutter |
| Snapshot contains all code | libapp.so has the entire app logic in native code | Use reFlutter dump + Ghidra for analysis |
| Platform channels expose APIs | Dart→Native bridge via MethodChannel | Search for `MethodChannel` in Java layer |
| SharedPreferences via plugins | `shared_preferences` plugin uses standard Android SharedPrefs | Check SharedPrefs as with any Android app |

### React Native-Specific Issues
| Issue | Description | How to Test |
|-------|-------------|------------|
| JS bundle readable (non-Hermes) | All app logic in plaintext JS | Beautify and read index.android.bundle |
| Hermes bytecode decompilable | Hermes bytecode can be reverse-engineered | Use hermes-dec or hbctool |
| Bridge exposes native modules | JS ↔ Native communication via bridge | Hook `CatalystInstanceImpl` or native modules |
| AsyncStorage not encrypted | React Native's default storage is plaintext SQLite | Check `/data/data/<pkg>/databases/RKStorage` |
| JailMonkey trivially bypassable | Most common RN root detection package | Patch the JS bundle or hook the native methods |
| Hermes bundle patchable | hbctool can modify and reassemble bytecode | Disassemble, modify, reassemble, repackage |

---

## Xamarin / .NET MAUI Analysis

Xamarin and .NET MAUI apps package .NET assemblies (DLLs) inside the APK. The app logic is written in C# and runs on the Mono runtime (Xamarin) or .NET runtime (.NET MAUI).

### Analysis Toolchain
| Tool | Purpose | Install |
|------|---------|---------|
| **ILSpy** | .NET decompiler (cross-platform) | github.com/icsharpcode/ILSpy |
| **dnSpy** | .NET debugger + decompiler (Windows) | github.com/dnSpy/dnSpy (archived, still works) |
| **dotPeek** | JetBrains .NET decompiler | jetbrains.com/decompiler |
| **Frida** | Hook Mono/NET runtime | `pip3 install frida-tools` |

### Step 1: Extract Assemblies
```bash
# After apktool decompilation
ls apktool-output/assemblies/

# Key assemblies to analyze:
# - Application-specific DLLs (company name, app name)
# - Xamarin.Essentials.dll - platform API access
# - System.Net.Http.dll - network calls
```

### Step 2: Decompile with ILSpy
Open the DLLs in ILSpy or dnSpy. Focus on:
- **Main application assembly** - contains the app logic
- **Network calls** - `HttpClient`, `WebClient`, custom API clients
- **Authentication** - token storage, login flows
- **Storage** - `SecureStorage`, `Preferences`, SQLite access
- **Certificate pinning** - `HttpClientHandler.ServerCertificateCustomValidationCallback`

### Step 3: Security-Relevant Searches in C#
```
# Certificate pinning
ServerCertificateCustomValidationCallback
ServicePointManager.ServerCertificateValidationCallback
X509Certificate2

# Storage
SecureStorage
Preferences.Set
Preferences.Get
SQLiteConnection

# Authentication
HttpClient
AuthenticationHeaderValue
Bearer

# Root detection
"com.topjohnwu.magisk"
"/system/bin/su"
IsDeviceRooted
```

### Step 4: Dynamic Analysis
Frida can hook Mono runtime methods:
```javascript
// Hook a C# method via Mono runtime
Java.perform(function() {
    // Xamarin methods are accessible through their Java wrappers
    // or via Mono runtime hooking
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            if (className.includes("md5") || className.includes("crc")) {
                // Xamarin generates proxy classes with MD5/CRC prefixes
                console.log("[*] Xamarin class: " + className);
            }
        },
        onComplete: function() {}
    });
});
```

### Xamarin-Specific Issues
| Issue | Description | How to Test |
|-------|-------------|------------|
| DLLs fully decompilable | .NET IL is highly readable | ILSpy on assemblies/ directory |
| SecureStorage may leak | Depends on Android Keystore impl | Check SharedPrefs for encrypted values |
| Mono runtime hookable | C# methods have Java bridges | Frida can intercept via proxy classes |
| Custom cert validation | Often done in C# handler | Search for ServerCertificateCustomValidationCallback |

---

## Unity Analysis

Unity apps come in two variants: **Mono** (older, .NET DLLs) and **IL2CPP** (newer, compiled to native C++).

### Analysis Toolchain
| Tool | Purpose | Install |
|------|---------|---------|
| **Il2CppDumper** | Extract class/method metadata from IL2CPP | github.com/Perfare/Il2CppDumper |
| **ILSpy/dnSpy** | Decompile Mono DLLs | See Xamarin section |
| **Ghidra** | Analyze IL2CPP native code | ghidra-sre.org |
| **Frida** | Hook native/Mono runtime | `pip3 install frida-tools` |

### IL2CPP Analysis
```bash
# 1. Extract metadata
# Il2CppDumper needs: libil2cpp.so + global-metadata.dat
Il2CppDumper libil2cpp.so global-metadata.dat output/

# Output includes:
# - dump.cs - C# class/method declarations with addresses
# - script.json - Ghidra/IDA import script
# - DummyDll/ - reconstructed DLLs for reference

# 2. Load into Ghidra
# Import libil2cpp.so (AARCH64)
# Run the generated script to apply method names and addresses
# Now you can navigate native code with C# method names
```

### Mono Analysis
```bash
# Managed DLLs are in assets/bin/Data/Managed/
# Assembly-CSharp.dll contains the app/game code
# Open with ILSpy for full C# source reconstruction
```

### Unity-Specific Security Issues
| Issue | Description | How to Test |
|-------|-------------|------------|
| IL2CPP metadata readable | Il2CppDumper extracts full class hierarchy | Run Il2CppDumper on libil2cpp.so + metadata |
| Mono DLLs fully decompilable | Standard .NET decompilation | ILSpy on Assembly-CSharp.dll |
| PlayerPrefs not encrypted | Unity's default key-value storage is plaintext | Check SharedPrefs for unity.* entries |
| Custom networking in C# | HTTP calls via UnityWebRequest or C# HttpClient | Search decompiled code for URL patterns |

### Common Cross-Framework Issues (All Frameworks)

All cross-platform apps still use standard Android components for:
- **SharedPreferences** - check for plaintext sensitive data
- **SQLite databases** - check for encryption
- **AndroidManifest.xml** - same exported component / permission analysis
- **Network Security Config** - may or may not be present
- **Native libraries** - additional .so files beyond the framework engine
- **Deep links** - handled by the Android wrapper layer
- **Push notifications** - Firebase/native push handling

**Always perform the standard Phase 1 (static analysis) on the Java/Kotlin wrapper layer**, even for cross-platform apps. The wrapper handles push notifications, deep links, permissions, and other platform-specific features that may have their own vulnerabilities.
