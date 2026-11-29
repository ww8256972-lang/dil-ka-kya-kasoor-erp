# Native Code Analysis Reference

## Table of Contents
1. [When Native Analysis Is Needed](#when-native-analysis-is-needed)
2. [Identifying Native Libraries](#identifying-native-libraries)
3. [Ghidra Workflow](#ghidra-workflow)
4. [radare2 / rizin Workflow](#radare2--rizin-workflow)
5. [JNI Bridge Analysis](#jni-bridge-analysis)
6. [Common Native Security Patterns](#common-native-security-patterns)
7. [Frida Native Hooking](#frida-native-hooking)
8. [Binary Hardening Review](#binary-hardening-review)
9. [MCP-Driven Decompilation (optional)](#mcp-driven-decompilation-optional)

---

## When Native Analysis Is Needed

Native library analysis (`.so` files) becomes necessary when:
- Security-critical logic is implemented in C/C++ via Android NDK
- Root detection, anti-tampering, or anti-hooking runs at native level
- Cryptographic operations use native implementations (OpenSSL, BoringSSL, custom)
- The app uses commercial protection SDKs (DexGuard, Arxan, Promon) that operate natively
- String encryption or class decryption happens in native code
- The app is built with a cross-platform framework (Flutter, React Native with Hermes, Unity/IL2CPP)

If the decompiled Java/Kotlin layer just contains thin wrappers that call `native` methods, the real logic lives in the `.so` files.

---

## Identifying Native Libraries

### Extraction
```bash
# From apktool output
ls -la apktool-output/lib/
# Typically: arm64-v8a/ armeabi-v7a/ x86/ x86_64/

# List libraries
ls apktool-output/lib/arm64-v8a/
# e.g., libapp.so, libnative-lib.so, libflutter.so

# From APK directly
unzip -l target.apk | grep '\.so$'
```

### Architecture Priority
For analysis, prefer **arm64-v8a** (most common on modern devices). Fall back to armeabi-v7a if arm64 is absent.

### Library Identification
```bash
# File type and architecture
file lib/arm64-v8a/libnative-lib.so

# List exported symbols (JNI entry points)
nm -D lib/arm64-v8a/libnative-lib.so | grep Java_
# Output: Java_com_example_app_NativeHelper_checkRoot

# List all dynamic symbols
nm -D lib/arm64-v8a/libnative-lib.so | head -50

# Check if symbols are stripped
readelf -s lib/arm64-v8a/libnative-lib.so | head -20
# If mostly empty → stripped binary (harder to analyze)

# List shared library dependencies
readelf -d lib/arm64-v8a/libnative-lib.so | grep NEEDED
```

### JNI Naming Convention
Native methods registered via standard JNI follow this pattern:
```
Java_<package>_<class>_<method>
```
Example: `Java_com_example_security_NativeCheck_isRooted`

Methods registered via `RegisterNatives()` in `JNI_OnLoad` won't have this prefix - they require deeper analysis.

---

## Ghidra Workflow

### Setup
1. Open Ghidra, create a new project
2. Import the `.so` file (File → Import File)
3. Select the correct processor: `AARCH64` for arm64-v8a, `ARM` for armeabi-v7a
4. Run auto-analysis (Analysis → Auto Analyze) with all default analyzers

### Analysis Steps

#### Step 1: Find JNI Entry Points
- In the Symbol Tree, search for `Java_` prefixed functions
- These are your entry points from the Java layer
- Double-click to navigate to the decompiled code

#### Step 2: Understand JNI Parameters
Every JNI function receives:
- `JNIEnv *env` - pointer to JNI function table (first parameter)
- `jobject this` or `jclass cls` - the Java object/class (second parameter)
- Actual method parameters follow

Ghidra may not automatically type these. Retype the first two parameters:
- Right-click parameter → Retype → Use `JNIEnv *` and `jobject`

#### Step 3: Trace JNI_OnLoad
If no `Java_` symbols exist, the library registers native methods dynamically:
- Navigate to `JNI_OnLoad` function
- Look for calls to `RegisterNatives`
- `RegisterNatives(env, cls, methods, numMethods)` where `methods` is a `JNINativeMethod` array
- Each entry contains: `{name, signature, function_pointer}`
- Follow the function pointers to find the actual implementations

#### Step 4: Identify Crypto Operations
Search for known crypto function names in the symbol table:
```
AES_encrypt, AES_decrypt, AES_set_encrypt_key
SHA256_Init, SHA256_Update, SHA256_Final
EVP_EncryptInit, EVP_DecryptInit
HMAC, HMAC_Init_ex
RSA_public_encrypt, RSA_private_decrypt
```

#### Step 5: String Analysis
- Window → Defined Strings
- Search for security-relevant strings: "root", "su", "frida", "magisk", "certificate", "pinning"
- Cross-reference strings to find the functions that use them

### Ghidra Tips
- Use the Decompiler window (not just disassembly) for C-like output
- Right-click → References → Find References To to trace cross-references
- Use Edit → Highlight → Set Highlight to track specific variables across the function
- If a function is large and complex, start from the return statement and work backwards

---

## radare2 / rizin Workflow

radare2 (or its fork rizin) is useful for quick command-line analysis without a GUI.

### Quick Analysis
```bash
# Open the library
r2 -A lib/arm64-v8a/libnative-lib.so

# List all functions
afl

# Filter for JNI functions
afl | grep Java_

# Seek to a function
s sym.Java_com_example_security_NativeCheck_isRooted

# Disassemble the function
pdf

# Decompile (with r2ghidra plugin)
pdg

# List strings
iz

# Search for specific strings
iz | grep -i root
iz | grep -i frida
iz | grep -i su

# Cross-references to a string
axt @ str.frida_server

# Find function calls
axt @ sym.some_function
```

### Scripting with r2pipe
For automated analysis, use r2pipe (Python):
```python
import r2pipe
r2 = r2pipe.open("libnative-lib.so")
r2.cmd("aaa")  # Full analysis

# Get all JNI functions
functions = r2.cmdj("aflj")
jni_funcs = [f for f in functions if f['name'].startswith('sym.Java_')]

for f in jni_funcs:
    print(f"JNI: {f['name']} at {hex(f['offset'])} ({f['size']} bytes)")
```

---

## JNI Bridge Analysis

### Static Registration (easy case)
Functions named `Java_<package>_<class>_<method>`:
```c
// Visible in decompiled code
JNIEXPORT jboolean JNICALL
Java_com_example_security_RootCheck_isDeviceRooted(JNIEnv *env, jobject this) {
    // Root detection logic here
    return check_su_binary() || check_build_tags();
}
```

### Dynamic Registration (harder case)
Functions registered in `JNI_OnLoad`:
```c
// JNI_OnLoad registers methods dynamically
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    vm->GetEnv((void**)&env, JNI_VERSION_1_6);

    JNINativeMethod methods[] = {
        {"isRooted", "()Z", (void*)native_is_rooted},
        {"checkIntegrity", "(Ljava/lang/String;)Z", (void*)native_check_integrity}
    };

    jclass cls = env->FindClass("com/example/security/NativeCheck");
    env->RegisterNatives(cls, methods, 2);

    return JNI_VERSION_1_6;
}
```

To find dynamically registered methods in Ghidra:
1. Go to `JNI_OnLoad`
2. Find the `RegisterNatives` call
3. The third argument points to the `JNINativeMethod` array
4. Navigate to that array in the data section
5. Each entry is 3 pointers: (name_string, signature_string, function_pointer)
6. Follow function_pointer to find the implementation

---

## Common Native Security Patterns

### Root Detection in Native Code
```c
// File existence checks via access()
access("/system/bin/su", F_OK);
access("/system/xbin/su", F_OK);
access("/sbin/su", F_OK);

// Reading /proc/self/maps for Magisk
fopen("/proc/self/mounts", "r");
// Searching for "magisk" in mount points

// System property checks via __system_property_get
__system_property_get("ro.build.tags", value);
// Checking for "test-keys"
```

### Anti-Frida in Native Code
```c
// Port scanning (connect to 27042)
struct sockaddr_in addr;
addr.sin_port = htons(27042);
connect(sock, (struct sockaddr*)&addr, sizeof(addr));

// /proc/self/maps scanning
FILE *fp = fopen("/proc/self/maps", "r");
while (fgets(line, sizeof(line), fp)) {
    if (strstr(line, "frida") || strstr(line, "gadget")) {
        // Frida detected!
    }
}

// Memory scanning for Frida strings
// Scanning process memory for "LIBFRIDA", "frida:rpc"
```

### Anti-Debugging in Native Code
```c
// ptrace self-attach
ptrace(PTRACE_TRACEME, 0, 0, 0);
// Returns -1 if already being traced (debugger attached)

// TracerPid check
FILE *fp = fopen("/proc/self/status", "r");
// Parse for "TracerPid:\tN" where N != 0 means debugger

// Timing checks
struct timespec start, end;
clock_gettime(CLOCK_MONOTONIC, &start);
// ... critical operation ...
clock_gettime(CLOCK_MONOTONIC, &end);
// If elapsed > threshold → debugger stepping
```

---

## Frida Native Hooking

### Hooking Exported Functions
```javascript
// Hook an exported native function by name
Interceptor.attach(Module.findExportByName("libnative-lib.so", "Java_com_example_security_NativeCheck_isRooted"), {
    onEnter: function(args) {
        console.log("[*] NativeCheck.isRooted() called");
        // args[0] = JNIEnv*, args[1] = jobject
    },
    onLeave: function(retval) {
        console.log("[*] Original return: " + retval);
        retval.replace(0); // 0 = false (jboolean)
        console.log("[+] Return overridden to false");
    }
});
```

### Hooking Non-Exported / Internal Functions
When the function isn't exported (stripped binary), find it by offset:
```javascript
// Base address of the library + function offset from Ghidra/r2
var base = Module.findBaseAddress("libnative-lib.so");
var funcAddr = base.add(0x1234); // Offset from disassembler

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        console.log("[*] Internal function called at " + funcAddr);
    },
    onLeave: function(retval) {
        retval.replace(0);
    }
});
```

### Hooking libc Functions Used for Detection
```javascript
// Hook access() to hide su binary
Interceptor.attach(Module.findExportByName("libc.so", "access"), {
    onEnter: function(args) {
        this.path = args[0].readUtf8String();
    },
    onLeave: function(retval) {
        if (this.path && (this.path.indexOf("su") !== -1 ||
            this.path.indexOf("magisk") !== -1)) {
            retval.replace(-1); // ENOENT - file not found
            console.log("[*] Blocked access() check for: " + this.path);
        }
    }
});

// Hook __system_property_get to spoof build tags
Interceptor.attach(Module.findExportByName("libc.so", "__system_property_get"), {
    onEnter: function(args) {
        this.name = args[0].readUtf8String();
        this.valueBuf = args[1];
    },
    onLeave: function(retval) {
        if (this.name === "ro.build.tags") {
            this.valueBuf.writeUtf8String("release-keys");
            console.log("[*] Spoofed ro.build.tags → release-keys");
        }
    }
});
```

### Monitoring Library Loading
```javascript
// Hook dlopen to detect when a library loads
Java.perform(function() {
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.loadLibrary0.overload("java.lang.Class", "java.lang.String")
        .implementation = function(cls, lib) {
            console.log("[*] Loading library: " + lib);
            this.loadLibrary0(cls, lib);
        };
});

// Alternative: native level
Interceptor.attach(Module.findExportByName(null, "dlopen"), {
    onEnter: function(args) {
        this.lib = args[0].readUtf8String();
        console.log("[*] dlopen: " + this.lib);
    }
});
```

---

## Binary Hardening Review

Beyond *what* a native library does, assess *how well it is built to resist exploitation*.
A memory-corruption bug in JNI code is far more dangerous in a binary with no mitigations.
`scripts/native-scan.sh` automates this (checksec-style) across every `.so`:

```bash
bash android-pt/scripts/native-scan.sh ./decompiled-output --output ./findings/
```

It reports five properties per library and flags any lib missing NX, RELRO, or a stack
canary as weakly hardened, emitting an aggregated finding (MASVS-CODE-4).

| Property | What it means | How it's checked | Weak if |
|----------|---------------|------------------|---------|
| **NX** | Non-executable stack | `readelf -lW` → `GNU_STACK` not `RWE` | stack is `RWE` |
| **RELRO** | GOT/relocation hardening | `GNU_RELRO` segment + `BIND_NOW`/`NOW` flag | `none` (no GNU_RELRO) |
| **Stack canary** | Stack-smashing detection | `__stack_chk_fail`/`__stack_chk_guard` in dynsyms | symbol absent |
| **FORTIFY** | Fortified libc wrappers | `*_chk` symbols (`__memcpy_chk`, …) | symbols absent |
| **PIE** | Position-independent | ELF `Type: DYN` | `EXEC` (rare for `.so`) |

Manual cross-check (when `native-scan.sh` flags a library):

```bash
readelf -lW libfoo.so | grep -E 'GNU_STACK|GNU_RELRO'   # NX + partial RELRO
readelf -dW libfoo.so | grep -E 'BIND_NOW|FLAGS'         # full RELRO
readelf --dyn-syms -W libfoo.so | grep -E '__stack_chk|_chk\b'  # canary + FORTIFY
```

Interpretation: a partial-RELRO, no-canary library that handles attacker-controlled input
(parsers, network buffers, crypto) is a priority for fuzzing and manual review. Remediation
is a rebuild with `-Wl,-z,relro,-z,now -fstack-protector-strong -D_FORTIFY_SOURCE=2`.

---

## MCP-Driven Decompilation (optional)

The default pipeline does a one-shot `apktool`/jadx decompile and then greps the output.
For deep native or obfuscated targets, an interactive **MCP server** lets the agent drive a
decompiler on demand - following cross-references and decompiling individual functions
instead of dumping everything up front. This is optional tooling, not a project dependency.

- **jadx-MCP** (`jadx-ai-mcp` / `jadx-mcp-server`): exposes a live jadx session - fetch a
  class's source, search methods, get smali, and crucially **walk xrefs**
  (`xrefs_to_method` / `xrefs_to_class`) to trace how a protection is reached.
- **Ghidra-MCP** (`GhidraMCP`): on-demand native decompilation - `decompile_function`,
  `get_xrefs_to/from`, rename symbols, set prototypes - for `.so`/JNI logic the grep pass
  can't reach.

When connected, prefer hypothesis-driven investigation: decompile the JNI entry point, follow
xrefs to the check that gates a sensitive flow, rename symbols as understanding compounds,
then generate a targeted Frida hook against the exact function - far stronger evidence than a
generic bypass.
