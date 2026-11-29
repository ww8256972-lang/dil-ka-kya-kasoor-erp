#!/usr/bin/env bash
# decompile.sh - Decompile APK/XAPK with jadx + apktool + framework detection
# Usage: decompile.sh [--deobf] [--output DIR] <apk_file>
set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Expanded as ${DEOBF_ARGS[@]+"${DEOBF_ARGS[@]}"}: Bash before 4.4 (3.2 is the macOS
# system Bash) aborts on "${ARR[@]}" for an empty array under `set -u`, which is every
# invocation without --deobf.
DEOBF_ARGS=()
OUTPUT_DIR=""
APK_FILE=""
TOOL_FAILURES=()

require_arg_value() {
    local option="$1"
    local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"
        exit 1
    fi
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --deobf)
            DEOBF_ARGS=(--deobf)
            shift
            ;;
        --output|-o)
            require_arg_value "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) [ -z "$APK_FILE" ] || { echo "Unexpected argument: $1" >&2; exit 2; }; APK_FILE="$1"; shift ;;
    esac
done

if [ -z "$APK_FILE" ]; then
    echo "Usage: decompile.sh [--deobf] [--output DIR] <apk_file>"
    echo ""
    echo "Options:"
    echo "  --deobf     Enable deobfuscation in jadx (recommended for obfuscated apps)"
    echo "  --output    Output directory (default: ./decompiled-<filename>)"
    exit 1
fi

if [ ! -f "$APK_FILE" ]; then
    echo "Error: File not found: $APK_FILE"
    exit 1
fi

# --- WSL Performance Optimization ---
# Copy APK to Linux filesystem if on Windows mount (10-100x I/O speedup)
WSL_APK_COPY=""
# shellcheck disable=SC2317,SC2329 # invoked indirectly by EXIT trap
cleanup_wsl() {
    if [ -n "$WSL_APK_COPY" ]; then rm -f "$WSL_APK_COPY"; fi
    return 0
}
trap cleanup_wsl EXIT
if grep -qi "microsoft" /proc/version 2>/dev/null; then
    APK_REALPATH="$(realpath "$APK_FILE" 2>/dev/null || echo "$APK_FILE")"
    if [[ "$APK_REALPATH" == /mnt/[a-z]/* ]]; then
        WSL_APK_COPY="$(mktemp -t "android-pt-decompile.XXXXXX.${APK_FILE##*.}")"
        echo -e "${CYAN}[*] WSL: Copying APK to Linux filesystem for faster decompilation...${NC}"
        cp "$APK_FILE" "$WSL_APK_COPY"
        APK_FILE="$WSL_APK_COPY"
    fi
fi

FILENAME=$(basename "$APK_FILE" | sed 's/\.[^.]*$//')
EXTENSION=$(printf '%s' "${APK_FILE##*.}" | tr '[:upper:]' '[:lower:]')

if [ -z "$OUTPUT_DIR" ]; then
    OUTPUT_DIR="./decompiled-${FILENAME}"
fi

mkdir -p "$OUTPUT_DIR"
TOOL_LOG_DIR="$OUTPUT_DIR/tool-logs"
TOOL_STATUS_FILE="$OUTPUT_DIR/tool-status.tsv"
mkdir -p "$TOOL_LOG_DIR"
APKTOOL_FRAMEWORK_DIR="$OUTPUT_DIR/apktool-framework"
mkdir -p "$APKTOOL_FRAMEWORK_DIR"
: > "$TOOL_STATUS_FILE"

run_logged_tool() {
    local label="$1"
    shift
    local safe_label log_file
    safe_label=$(printf '%s' "$label" | tr -cs 'A-Za-z0-9._-' '_')
    log_file="$TOOL_LOG_DIR/${safe_label}.log"
    local status
    if "$@" > "$log_file" 2>&1; then
        tail -5 "$log_file" || true
        printf '%s\t0\t%s\n' "$label" "tool-logs/${safe_label}.log" >> "$TOOL_STATUS_FILE"
        return 0
    else
        status=$?
    fi
    echo -e "  ${YELLOW}[!] $label exited with status $status${NC}"
    tail -10 "$log_file" || true
    printf '%s\t%s\t%s\n' "$label" "$status" "tool-logs/${safe_label}.log" >> "$TOOL_STATUS_FILE"
    TOOL_FAILURES+=("$label")
    return "$status"
}

select_xapk_output_dir() {
    local prefix="$1"
    local preferred

    for preferred in "$OUTPUT_DIR/${prefix}-base" "$OUTPUT_DIR/${prefix}-base-master" "$OUTPUT_DIR/${prefix}-master"; do
        if [ -d "$preferred" ]; then
            printf '%s' "$preferred"
            return 0
        fi
    done

    # NOTE: the loop below runs in a pipeline subshell, so `return`/`exit` cannot
    # propagate to the function. Emit one newline-terminated path and let `head -1`
    # collapse to a single result (command substitution strips the trailing newline).
    find "$OUTPUT_DIR" -maxdepth 1 -name "${prefix}-*" -type d 2>/dev/null | sort | while IFS= read -r candidate; do
        if [ "$prefix" = "apktool" ] && [ -f "$candidate/AndroidManifest.xml" ]; then
            printf '%s\n' "$candidate"
            break
        fi
        if [ "$prefix" = "jadx" ] && [ -d "$candidate/sources" ]; then
            printf '%s\n' "$candidate"
            break
        fi
    done | head -1
}

echo "=== Android PT - Decompilation ==="
echo "Target: $APK_FILE"
echo "Output: $OUTPUT_DIR"
echo ""

# Handle XAPK (ZIP containing multiple APKs)
if [ "$EXTENSION" = "xapk" ]; then
    echo "[*] XAPK detected - extracting bundle..."
    XAPK_DIR="$OUTPUT_DIR/xapk-contents"
    mkdir -p "$XAPK_DIR"
    unzip -q -o "$APK_FILE" -d "$XAPK_DIR"

    # Find and process each APK inside
    while IFS= read -r inner_apk; do
        INNER_NAME=$(basename "$inner_apk" .apk)
        echo ""
        echo "[*] Processing: $INNER_NAME.apk"

        # jadx decompilation
        echo "  [1/2] Running jadx..."
        run_logged_tool "jadx ($INNER_NAME.apk)" jadx ${DEOBF_ARGS[@]+"${DEOBF_ARGS[@]}"} --show-bad-code -d "$OUTPUT_DIR/jadx-$INNER_NAME" "$inner_apk" || true

        # apktool decompilation
        echo "  [2/2] Running apktool..."
        run_logged_tool "apktool ($INNER_NAME.apk)" apktool d -f --frame-path "$APKTOOL_FRAMEWORK_DIR" -o "$OUTPUT_DIR/apktool-$INNER_NAME" "$inner_apk" || true
    done < <(find "$XAPK_DIR" -name "*.apk")
    echo ""
    echo "[+] XAPK processing complete"
    # Set output dirs for framework detection - prefer "base" APK, fallback to first found
    if [ -d "$OUTPUT_DIR/jadx-base" ]; then
        JADX_OUT="$OUTPUT_DIR/jadx-base"
    else
        JADX_OUT=$(select_xapk_output_dir "jadx" || true)
    fi
    if [ -d "$OUTPUT_DIR/apktool-base" ]; then
        APKTOOL_OUT="$OUTPUT_DIR/apktool-base"
    else
        APKTOOL_OUT=$(select_xapk_output_dir "apktool" || true)
    fi

    if [ -z "${JADX_OUT:-}" ] && [ -z "${APKTOOL_OUT:-}" ]; then
        echo -e "  ${RED}[X] No usable APK outputs were produced from the XAPK${NC}"
        exit 2
    fi

    # Validate jadx output for XAPK
    JAVA_COUNT=0
    if [ -n "$JADX_OUT" ] && [ -d "$JADX_OUT" ]; then
        JAVA_COUNT=$(find "$JADX_OUT/sources" \( -name "*.java" -o -name "*.kt" \) 2>/dev/null | wc -l | tr -d ' ') || JAVA_COUNT=0
    fi
    if [ "${JAVA_COUNT:-0}" -eq 0 ]; then
        echo -e "  ${YELLOW}[!] WARNING: No Java/Kotlin source files produced by jadx${NC}"
        echo "  The APK may be packed/encrypted. Consider:"
        echo "    - Using --deobf flag"
        echo "    - Manual analysis with Ghidra for native code"
        echo "    - Checking for packer signatures in native libraries"
    fi
else
    # Standard APK processing

    # Step 1: jadx (Java/Kotlin source)
    echo "[1/2] Running jadx decompilation..."
    run_logged_tool "jadx" jadx ${DEOBF_ARGS[@]+"${DEOBF_ARGS[@]}"} --show-bad-code -d "$OUTPUT_DIR/jadx-output" "$APK_FILE" || true
    echo "  -> Java/Kotlin sources: $OUTPUT_DIR/jadx-output/sources/"
    echo "  -> Resources: $OUTPUT_DIR/jadx-output/resources/"

    # Validate jadx output
    JAVA_COUNT=$(find "$OUTPUT_DIR/jadx-output/sources" \( -name "*.java" -o -name "*.kt" \) 2>/dev/null | wc -l | tr -d ' ') || JAVA_COUNT=0
    if [ "${JAVA_COUNT:-0}" -eq 0 ]; then
        echo -e "  ${YELLOW}[!] WARNING: No Java/Kotlin source files produced by jadx${NC}"
        echo "  The APK may be packed/encrypted. Consider:"
        echo "    - Using --deobf flag"
        echo "    - Manual analysis with Ghidra for native code"
        echo "    - Checking for packer signatures in native libraries"
    fi

    echo ""

    # Step 2: apktool (smali + resources)
    echo "[2/2] Running apktool decompilation..."
    run_logged_tool "apktool" apktool d -f --frame-path "$APKTOOL_FRAMEWORK_DIR" -o "$OUTPUT_DIR/apktool-output" "$APK_FILE" || true
    echo "  -> Smali: $OUTPUT_DIR/apktool-output/smali/"
    echo "  -> Manifest: $OUTPUT_DIR/apktool-output/AndroidManifest.xml"
    echo "  -> Resources: $OUTPUT_DIR/apktool-output/res/"

    APKTOOL_OUT="$OUTPUT_DIR/apktool-output"
    JADX_OUT="$OUTPUT_DIR/jadx-output"
fi

echo ""
echo "=== Framework Detection ==="

FRAMEWORK="native"

# Flutter detection
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT/lib" -type f -name libflutter.so -print -quit 2>/dev/null | grep -q .; then
    FRAMEWORK="flutter"
    echo "[!] FLUTTER APP DETECTED"
    echo "    -> libflutter.so found (Flutter engine)"
    if find "$APKTOOL_OUT/lib" -type f -name libapp.so -print -quit 2>/dev/null | grep -q .; then
        echo "    -> libapp.so found (Dart AOT compiled code)"
    fi
    echo ""
    echo "    IMPORTANT: Standard jadx decompilation won't show Dart logic."
    echo "    Additional tools needed:"
    echo "      - reFlutter: pip3 install reflutter"
    echo "      - blutter: github.com/aspect-project/blutter"
    echo "      - Ghidra: for libapp.so native analysis"
    echo "    See references/cross-framework.md for the full Flutter workflow."
fi

# React Native detection
if [ -n "${APKTOOL_OUT:-}" ] && [ -f "$APKTOOL_OUT/assets/index.android.bundle" ]; then
    FRAMEWORK="reactnative"
    BUNDLE_TYPE=$(file "$APKTOOL_OUT/assets/index.android.bundle" 2>/dev/null | head -1)
    echo "[!] REACT NATIVE APP DETECTED"
    echo "    -> index.android.bundle found"

    if echo "$BUNDLE_TYPE" | grep -qi "hermes"; then
        echo "    -> Bundle type: Hermes bytecode (compiled)"
        echo ""
        echo "    Additional tools needed:"
        echo "      - hermes-dec: pip3 install hermes-dec"
        echo "      - hbctool: pip3 install hbctool"
        echo "    See references/cross-framework.md for the Hermes workflow."
    else
        echo "    -> Bundle type: Plain JavaScript (readable)"
        echo ""
        echo "    The JS bundle can be beautified and read directly:"
        echo "      js-beautify assets/index.android.bundle > beautified.js"
    fi
fi

# React Native with Hermes engine
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT/lib" -type f -name libhermes.so -print -quit 2>/dev/null | grep -q .; then
    if [ "$FRAMEWORK" != "reactnative" ]; then
        FRAMEWORK="reactnative"
        echo "[!] REACT NATIVE APP DETECTED (Hermes engine present)"
    fi
fi

# Xamarin / .NET MAUI detection
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT/assemblies" -maxdepth 1 -type f -name '*.dll' -print -quit 2>/dev/null | grep -q .; then
    FRAMEWORK="xamarin"
    echo "[!] XAMARIN / .NET MAUI APP DETECTED"
    echo "    -> .NET assemblies found in assemblies/"
    echo ""
    echo "    Additional tools needed:"
    echo "      - ILSpy or dnSpy: .NET decompiler for DLL analysis"
    echo "      - dotPeek: JetBrains .NET decompiler"
fi

# Unity detection
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT/lib" -type f -name libil2cpp.so -print -quit 2>/dev/null | grep -q .; then
    FRAMEWORK="unity-il2cpp"
    echo "[!] UNITY APP DETECTED (IL2CPP backend)"
    echo "    -> libil2cpp.so found"
    echo ""
    echo "    Additional tools needed:"
    echo "      - Il2CppDumper: extract class/method info"
    echo "      - Ghidra: for native code analysis"
elif [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT/assets/bin/Data/Managed" -maxdepth 1 -type f -name '*.dll' -print -quit 2>/dev/null | grep -q .; then
    FRAMEWORK="unity-mono"
    echo "[!] UNITY APP DETECTED (Mono backend)"
    echo "    -> Managed DLLs found in assets/"
    echo ""
    echo "    Use ILSpy/dnSpy to decompile the managed DLLs."
fi

if [ "$FRAMEWORK" = "native" ]; then
    echo "[*] Native Java/Kotlin app (no cross-platform framework detected)"
fi

echo ""
echo "=== Obfuscation & Protection Detection ==="

OBFUSCATION_LEVEL="none"
PROTECTIONS=()

# ProGuard/R8 detection
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" -name "proguard" -type d 2>/dev/null | head -1 | grep -q .; then
    PROTECTIONS+=("ProGuard/R8 (proguard directory found)")
    OBFUSCATION_LEVEL="proguard"
fi
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" -name "mapping.txt" 2>/dev/null | head -1 | grep -q .; then
    PROTECTIONS+=("ProGuard/R8 (mapping.txt found)")
    OBFUSCATION_LEVEL="proguard"
fi

# Calculate percentage of short class names (indicator of obfuscation)
if [ -n "${JADX_OUT:-}" ] && [ -d "$JADX_OUT/sources" ]; then
    TOTAL_CLASSES=$(find "$JADX_OUT/sources" -name "*.java" 2>/dev/null | wc -l | tr -d ' ') || TOTAL_CLASSES=0
    SHORT_CLASSES=$(find "$JADX_OUT/sources" \( -name "?.java" -o -name "??.java" \) 2>/dev/null | wc -l | tr -d ' ') || SHORT_CLASSES=0
    if [ "$TOTAL_CLASSES" -gt 0 ]; then
        SHORT_PCT=$(awk "BEGIN {printf \"%.0f\", ($SHORT_CLASSES / $TOTAL_CLASSES) * 100}")
        if [ "$SHORT_PCT" -gt 30 ]; then
            PROTECTIONS+=("Heavy obfuscation detected ($SHORT_PCT% short class names)")
            OBFUSCATION_LEVEL="heavy"
        elif [ "$SHORT_PCT" -gt 10 ]; then
            PROTECTIONS+=("Moderate obfuscation detected ($SHORT_PCT% short class names)")
            if [ "$OBFUSCATION_LEVEL" = "none" ]; then OBFUSCATION_LEVEL="moderate"; fi
        fi
    fi
fi

# Packer/Protector detection
# "lib-name:Vendor" pairs. Plain indexed array instead of `declare -A` so this runs
# on bash 3.2 (macOS default) as well as bash 4+.
PACKER_SIGS=(
    "libsecexe.so:Bangcle"
    "libsecmain.so:Bangcle"
    "libjiagu.so:Qihoo 360"
    "libjiagu_art.so:Qihoo 360"
    "libshella.so:Tencent Legu"
    "libBugly.so:Tencent"
    "libexecmain.so:Ijiami"
    "libDexHelper.so:Secneo/Bangcle"
    "libapptoolkit.so:Alibaba"
    "libmobisec.so:Alibaba"
    "libnesec.so:NetEase"
    "libnqshield.so:NQ Shield"
    "libkdp.so:Kiwi/Kingsoft"
    "libdexprotector.so:DexProtector"
)
for sig in "${PACKER_SIGS[@]}"; do
    sig_name="${sig%%:*}"
    sig_label="${sig#*:}"
    if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" -name "$sig_name" 2>/dev/null | head -1 | grep -q .; then
        PROTECTIONS+=("Packer: $sig_label ($sig_name)")
        OBFUSCATION_LEVEL="packed"
    fi
done

# Commercial protector detection (in code/libs)
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" -path "*/com/arxan/*" 2>/dev/null | head -1 | grep -q .; then
    PROTECTIONS+=("Arxan/Digital.ai protection")
    OBFUSCATION_LEVEL="commercial"
fi
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" -path "*/io/promon/*" 2>/dev/null | head -1 | grep -q .; then
    PROTECTIONS+=("Promon SHIELD")
    OBFUSCATION_LEVEL="commercial"
fi
if [ -n "${APKTOOL_OUT:-}" ] && find "$APKTOOL_OUT" \( -path "*/com/guardsquare/*" -o -name "dexguard-*.jar" \) 2>/dev/null | head -1 | grep -q .; then
    PROTECTIONS+=("DexGuard (GuardSquare)")
    OBFUSCATION_LEVEL="commercial"
fi

# APKiD: YARA over DEX/ELF bytes - detects packers, obfuscators, anti-VM/anti-debug
# bytecode, and (via the dexlib2/dexmerge manipulators) apktool-repackaging artifacts
# that filename-based detection misses. Optional: runs only when apkid is installed.
if command -v apkid >/dev/null 2>&1 && [ -f "$APK_FILE" ]; then
    echo "  [*] Running APKiD (DEX/ELF structural signatures)..."
    APKID_JSON="$OUTPUT_DIR/apkid.json"
    if apkid -j "$APK_FILE" > "$APKID_JSON" 2>/dev/null && [ -s "$APKID_JSON" ]; then
        # Summarize matches by category using python3 (jq may be absent).
        APKID_SUMMARY=$(python3 - "$APKID_JSON" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
cats = {}
for f in data.get("files", []):
    for cat, vals in (f.get("matches") or {}).items():
        if cat == "compiler":
            continue
        for v in vals:
            cats.setdefault(cat, set()).add(v)
for cat in ("packer", "obfuscator", "anti_vm", "anti_debug", "anti_disassembly", "manipulator", "abnormal"):
    if cat in cats:
        print("%s: %s" % (cat.replace("_", "-"), ", ".join(sorted(cats[cat]))))
PYEOF
)
        if [ -n "$APKID_SUMMARY" ]; then
            while IFS= read -r apkid_line; do
                [ -n "$apkid_line" ] || continue
                PROTECTIONS+=("APKiD $apkid_line")
                case "$apkid_line" in
                    packer:*|obfuscator:*) OBFUSCATION_LEVEL="packed" ;;
                esac
            done <<< "$APKID_SUMMARY"
        fi
    else
        echo "  [~] APKiD produced no parseable output (skipping)"
        rm -f "$APKID_JSON" 2>/dev/null || true
    fi
fi

if [ ${#PROTECTIONS[@]} -gt 0 ]; then
    for p in "${PROTECTIONS[@]}"; do
        echo "  [!] $p"
    done
else
    echo "  [*] No obfuscation or protection detected"
fi
echo ""

echo "=== Native Libraries ==="
if [ -n "${APKTOOL_OUT:-}" ] && [ -d "$APKTOOL_OUT/lib" ]; then
    for arch_dir in "$APKTOOL_OUT"/lib/*/; do
        if [ -d "$arch_dir" ]; then
            ARCH=$(basename "$arch_dir")
            SO_COUNT=$(find "$arch_dir" -name "*.so" 2>/dev/null | wc -l | tr -d ' ') || SO_COUNT=0
            echo "  $ARCH: $SO_COUNT .so file(s)"
        fi
    done
else
    echo "  No native libraries found"
fi
echo ""

# Generate app-info.txt
APP_INFO_FILE="$OUTPUT_DIR/app-info.txt"
{
    echo "=== Application Info ==="
    echo ""

    # Package and version
    if [ -n "${APKTOOL_OUT:-}" ] && [ -f "$APKTOOL_OUT/AndroidManifest.xml" ]; then
        PKG=$(grep -o 'package="[^"]*"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null | head -1 | sed 's/package="\(.*\)"/\1/' || echo "N/A")
        VERSION_NAME=$(grep -o 'android:versionName="[^"]*"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null | head -1 | sed 's/android:versionName="\(.*\)"/\1/' || echo "N/A")
        VERSION_CODE=$(grep -o 'android:versionCode="[^"]*"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null | head -1 | sed 's/android:versionCode="\(.*\)"/\1/' || echo "N/A")
        MIN_SDK=$(grep -o 'android:minSdkVersion="[^"]*"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null | head -1 | sed 's/android:minSdkVersion="\(.*\)"/\1/' || echo "N/A")
        TARGET_SDK=$(grep -o 'android:targetSdkVersion="[^"]*"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null | head -1 | sed 's/android:targetSdkVersion="\(.*\)"/\1/' || echo "N/A")

        # Fallback: check apktool.yml for SDK versions
        if [ "$MIN_SDK" = "N/A" ] && [ -f "$APKTOOL_OUT/apktool.yml" ]; then
            MIN_SDK=$(grep -o 'minSdkVersion:.*' "$APKTOOL_OUT/apktool.yml" 2>/dev/null | head -1 | sed "s/minSdkVersion:\s*['\"]*\([0-9]*\).*/\1/" || echo "N/A")
        fi
        if [ "$TARGET_SDK" = "N/A" ] && [ -f "$APKTOOL_OUT/apktool.yml" ]; then
            TARGET_SDK=$(grep -o 'targetSdkVersion:.*' "$APKTOOL_OUT/apktool.yml" 2>/dev/null | head -1 | sed "s/targetSdkVersion:\s*['\"]*\([0-9]*\).*/\1/" || echo "N/A")
        fi

        echo "Package: $PKG"
        echo "Version: $VERSION_NAME (code: $VERSION_CODE)"
        echo "Min SDK: $MIN_SDK"
        echo "Target SDK: $TARGET_SDK"

        # Permissions
        TOTAL_PERMS=$(grep -c 'uses-permission' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null) || TOTAL_PERMS=0
        DANGEROUS_PERMS=$(grep -cE '(CAMERA|ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION|READ_CONTACTS|WRITE_CONTACTS|READ_SMS|SEND_SMS|RECEIVE_SMS|READ_PHONE_STATE|CALL_PHONE|RECORD_AUDIO|READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE)' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null) || DANGEROUS_PERMS=0
        echo "Permissions: $TOTAL_PERMS total, $DANGEROUS_PERMS dangerous"

        # Exported components
        EXPORTED=$(grep -c 'android:exported="true"' "$APKTOOL_OUT/AndroidManifest.xml" 2>/dev/null) || EXPORTED=0
        echo "Exported components: $EXPORTED"
    fi

    echo ""
    echo "Framework: $FRAMEWORK"
    echo "Obfuscation: $OBFUSCATION_LEVEL"

    # DEX count
    DEX_COUNT=0
    if [ -n "${APKTOOL_OUT:-}" ]; then
        DEX_COUNT=$(find "$APKTOOL_OUT" -name "*.dex" 2>/dev/null | wc -l | tr -d ' ') || DEX_COUNT=0
    fi
    echo "DEX files: $DEX_COUNT"

    # Native architectures
    echo ""
    echo "=== Native Architectures ==="
    if [ -n "${APKTOOL_OUT:-}" ] && [ -d "$APKTOOL_OUT/lib" ]; then
        for arch_dir in "$APKTOOL_OUT"/lib/*/; do
            if [ -d "$arch_dir" ]; then
                ARCH=$(basename "$arch_dir")
                SO_COUNT=$(find "$arch_dir" -name "*.so" 2>/dev/null | wc -l | tr -d ' ') || SO_COUNT=0
                echo "$ARCH: $SO_COUNT .so files"
            fi
        done
    else
        echo "None"
    fi

    echo ""
    echo "=== Source Files ==="
    if [ -n "${JADX_OUT:-}" ] && [ -d "$JADX_OUT/sources" ]; then
        JAVA_FILES=$(find "$JADX_OUT/sources" -name "*.java" 2>/dev/null | wc -l | tr -d ' ') || JAVA_FILES=0
        KT_FILES=$(find "$JADX_OUT/sources" -name "*.kt" 2>/dev/null | wc -l | tr -d ' ') || KT_FILES=0
        echo "Java: $JAVA_FILES files"
        echo "Kotlin: $KT_FILES files"
    fi
} > "$APP_INFO_FILE"

echo "[*] App info saved to: $APP_INFO_FILE"

echo ""
echo "=== Decompilation Complete ==="
echo ""
echo "Key files to examine first:"
if [ -n "${APKTOOL_OUT:-}" ]; then
    echo "  1. $APKTOOL_OUT/AndroidManifest.xml"
else
    echo "  1. AndroidManifest.xml: NOT FOUND (apktool output unavailable)"
fi

if [ -n "${APKTOOL_OUT:-}" ] && [ -f "$APKTOOL_OUT/res/xml/network_security_config.xml" ]; then
    echo "  2. $APKTOOL_OUT/res/xml/network_security_config.xml (FOUND)"
else
    echo "  2. Network Security Config: NOT FOUND (default system behavior)"
fi

echo "  3. Java/Kotlin source code in jadx output"
echo "  4. $APP_INFO_FILE"
echo ""
echo "Next steps:"
echo "  - Run find-secrets.sh against the jadx output"
echo "  - Run extract-endpoints.sh to find API URLs"
echo "  - Analyze the manifest for exported components and permissions"
if [ "$FRAMEWORK" != "native" ]; then
    echo "  - Read references/cross-framework.md for $FRAMEWORK-specific analysis"
fi

if [ "${#TOOL_FAILURES[@]}" -gt 0 ]; then
    echo ""
    echo -e "${YELLOW}[!] Decompilation completed with tool failures:${NC}"
    for failed_tool in "${TOOL_FAILURES[@]}"; do
        echo "    - $failed_tool"
    done
    exit 2
fi

exit 0
