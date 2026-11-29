#!/usr/bin/env bash
# protection-map.sh - Identify security protections and anti-analysis mechanisms
# Usage: protection-map.sh <decompiled_directory> [--output DIR] [--app-package com.example.app]
set -euo pipefail

SOURCE_DIR="${1:-.}"
OUTPUT_DIR=""
APP_PACKAGE=""
shift || true

require_arg_value() {
    local option="$1"
    local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"
        exit 1
    fi
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --output|-o)
            require_arg_value "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --app-package|-p)
            require_arg_value "$1" "${2:-}"
            APP_PACKAGE="$2"
            shift 2
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: protection-map.sh <decompiled_directory> [--output DIR] [--app-package pkg]"
    exit 1
fi

YELLOW='\033[0;33m'
GREEN='\033[0;32m'
NC='\033[0m'

APP_PACKAGE_PATH=""
APP_PACKAGE_SCOPE_REGEX=""
if [ -n "$APP_PACKAGE" ]; then
    APP_PACKAGE_PATH=$(echo "$APP_PACKAGE" | tr '.' '/')
    APP_PACKAGE_SCOPE_REGEX="(^|/)${APP_PACKAGE_PATH}/"
fi

PROTECTION_COUNT=0
JSON_ITEMS=""
PROTECTION_MD=""

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

json_array_from_lines() {
    # Build a JSON string array from stdin lines. Escapes backslash, quote, tab
    # and CR, then strips any remaining control characters so the output stays
    # valid JSON even for smali / minified JS containing literal control bytes.
    awk '
        BEGIN { first=1 }
        {
            gsub(/\\/,"\\\\");
            gsub(/"/,"\\\"");
            gsub(/\t/,"\\t");
            gsub(/\r/,"\\r");
            gsub(/[[:cntrl:]]/," ");
            printf "%s      \"%s\"", first ? "" : ",\n", $0;
            first=0
        }
        END { if (first) printf "      \"\""; printf "\n" }
    '
}

search_pattern() {
    local includes="$1"
    local pattern="$2"
    local results

    local include_args=()
    read -r -a include_args <<< "$includes"
    # Scope before truncation. Dependency-heavy trees can otherwise fill the first
    # 20 matches and hide a protection implemented by the app. Keep manifests and
    # resources because network security configuration is not package-scoped.
    if [ -n "$APP_PACKAGE_PATH" ]; then
        results=$(grep -rn "${include_args[@]}" -iE "$pattern" "$SOURCE_DIR" 2>/dev/null \
            | grep -E "$APP_PACKAGE_SCOPE_REGEX|/resources/|/res/|AndroidManifest\.xml" \
            | head -20 || true)
    else
        results=$(grep -rn "${include_args[@]}" -iE "$pattern" "$SOURCE_DIR" 2>/dev/null | head -20 || true)
    fi
    printf '%s' "$results"
}

record_protection() {
    local key="$1"
    local title="$2"
    local category="$3"
    local confidence="$4"
    local level="$5"
    local includes="$6"
    local pattern="$7"
    local notes="$8"
    # The MASVS control the mechanism belongs to. Carried here so the protection map is
    # mappable to the framework like findings are: obfuscation was detected all along
    # but nothing recorded it as MASVS-RESILIENCE-3, so the control looked uncovered.
    local masvs="$9"

    local results
    results=$(search_pattern "$includes" "$pattern")

    if [ -z "$results" ]; then
        return 0
    fi

    PROTECTION_COUNT=$((PROTECTION_COUNT + 1))
    local count
    count=$(echo "$results" | wc -l | tr -d ' ')

    echo -e "${GREEN}[PROTECTION]${NC} $title ($count hit(s)) [$category / $level / $confidence]"
    echo "$results" | while IFS= read -r line; do
        echo "  $line"
    done
    echo ""

    PROTECTION_MD="${PROTECTION_MD}
## $title

**Type**: Protection
**Category**: $category
**MASVS Control**: $masvs
**Confidence**: $confidence
**Level**: $level

### Notes
$notes

### Evidence
\`\`\`
$(echo "$results" | head -10)
\`\`\`
"

    JSON_ITEMS="${JSON_ITEMS}${JSON_ITEMS:+,}
  {
    \"key\": \"$(json_escape "$key")\",
    \"title\": \"$(json_escape "$title")\",
    \"type\": \"protection\",
    \"category\": \"$(json_escape "$category")\",
    \"masvs_control\": \"$(json_escape "$masvs")\",
    \"confidence\": \"$(json_escape "$confidence")\",
    \"level\": \"$(json_escape "$level")\",
    \"notes\": \"$(json_escape "$notes")\",
    \"evidence\": [
$(echo "$results" | head -10 | json_array_from_lines)
    ]
  }"
}

echo "=== Android PT - Protection Map ==="
echo "Scanning: $SOURCE_DIR"
if [ -n "$APP_PACKAGE" ]; then
    echo "App package: $APP_PACKAGE"
fi
echo ""

JAVA_KT="--include=*.java --include=*.kt"
JAVA_KT_SMALI="--include=*.java --include=*.kt --include=*.smali"
ALL_CODE="--include=*.java --include=*.kt --include=*.smali --include=*.c --include=*.cpp --include=*.h"

record_protection \
    "ssl-pinning" \
    "SSL Pinning / Identity Pinning" \
    "network" \
    "HIGH" \
    "layered" \
    "$JAVA_KT_SMALI --include=*.xml" \
    "CertificatePinner|TrustKit|pin-set|sha256/|sha256\\/|certificatePins|CertificateTransparency" \
    "Pinning is present. Use this map to target bypasses only when the user explicitly requests Frida or dynamic testing." \
    "MASVS-NETWORK-2"

record_protection \
    "custom-tls-trust" \
    "Custom TLS Trust Handling (Review Required)" \
    "network" \
    "MEDIUM" \
    "unknown" \
    "$JAVA_KT_SMALI --include=*.xml" \
    "checkServerTrusted|X509TrustManager|HostnameVerifier|networkSecurityConfig|network_security_config" \
    "Custom trust handling is present, but this signal alone cannot distinguish pinning from permissive trust. Review the implementation before classifying it as a protection." \
    "MASVS-NETWORK-1"

record_protection \
    "root-detection" \
    "Root Detection" \
    "resilience" \
    "HIGH" \
    "layered" \
    "$JAVA_KT_SMALI" \
    "RootBeer|isRooted|isDeviceRooted|/system/xbin/su|/system/bin/su|magisk|test-keys|ro.secure|ro.debuggable|which su|busybox" \
    "Root detection is present. Determine bypass difficulty from the spread of checks and whether native support is used." \
    "MASVS-RESILIENCE-1"

record_protection \
    "play-integrity" \
    "Play Integrity / Device Integrity" \
    "resilience" \
    "HIGH" \
    "server-backed" \
    "$JAVA_KT_SMALI" \
    "PlayIntegrityManager|IntegrityTokenRequest|IntegrityTokenResponse|requestIntegrityToken|deviceRecognitionVerdict|appRecognitionVerdict|MEETS_(BASIC|DEVICE|STRONG)_INTEGRITY" \
    "Play Integrity is present. This is detection-only in full scan; do not generate bypasses unless the user asks for them." \
    "MASVS-RESILIENCE-1"

record_protection \
    "anti-debug" \
    "Anti-Debugging" \
    "resilience" \
    "HIGH" \
    "layered" \
    "$ALL_CODE" \
    "isDebuggerConnected|waitingForDebugger|ptrace|TracerPid|Debug\\.isDebuggerConnected|android\\.os\\.Debug|syscall\\s*\\(.*ptrace" \
    "Anti-debug logic detected. Prefer correlating Java and native checks before deciding hook points." \
    "MASVS-RESILIENCE-4"

record_protection \
    "anti-frida" \
    "Anti-Frida / Anti-Hooking" \
    "resilience" \
    "HIGH" \
    "native-assisted" \
    "$ALL_CODE" \
    "frida|27042|gmain|gdbus|gum-js-loop|/proc/self/maps|/proc/self/fd|D-BUS|dbus|LIBFRIDA|frida-agent|frida-server|xposed|lsposed|substrate|zygisk" \
    "Anti-Frida or anti-hooking indicators were found. Review both string checks and runtime environment checks before planning a bypass." \
    "MASVS-RESILIENCE-4"

record_protection \
    "anti-tampering" \
    "Anti-Tampering / Integrity Checks" \
    "resilience" \
    "MEDIUM" \
    "layered" \
    "$JAVA_KT_SMALI" \
    "GET_SIGNING_CERTIFICATES|GET_SIGNATURES|SigningInfo|verify(Signature|Apk|Package)|check(Signature|Integrity)|apkDigest|classes\\.dex.{0,80}(MessageDigest|CRC32|checksum)|(MessageDigest|CRC32|checksum).{0,80}classes\\.dex|getPackageInfo[[:space:]]*\\([^)]*(GET_SIGNING_CERTIFICATES|GET_SIGNATURES)" \
    "Integrity or signature verification is present. Confirm whether the check gates app startup, auth, or only telemetry." \
    "MASVS-RESILIENCE-2"

record_protection \
    "emulator-detection" \
    "Emulator Detection" \
    "resilience" \
    "HIGH" \
    "basic" \
    "$JAVA_KT_SMALI" \
    "isEmulator|goldfish|ranchu|generic_x86|sdk_gphone|Build\\.FINGERPRINT|Build\\.MODEL|ro\\.kernel\\.qemu|Genymotion" \
    "Emulator detection is present. Evaluate coverage breadth before treating it as a strong control." \
    "MASVS-RESILIENCE-4"

record_protection \
    "biometric" \
    "Biometric / Local Authentication Controls" \
    "authentication" \
    "MEDIUM" \
    "basic" \
    "$JAVA_KT" \
    "BiometricPrompt|FingerprintManager|CryptoObject|setAllowedAuthenticators|authenticate\\(" \
    "Local authentication code is present. Determine whether CryptoObject is used before considering bypass value." \
    "MASVS-AUTH-2"

record_protection \
    "obfuscation" \
    "Obfuscation / Static Analysis Resistance" \
    "resilience" \
    "MEDIUM" \
    "basic" \
    "$JAVA_KT_SMALI" \
    "StringFog|DexGuard|iXGuard|Guardsquare|relinker|StringDecryptor|decryptString|decodeObfuscated|encryptedStrings" \
    "Obfuscation or string protection indicators were found. Correlate with decompile quality and native bridges." \
    "MASVS-RESILIENCE-3"

if [ "$PROTECTION_COUNT" -eq 0 ]; then
    echo -e "${YELLOW}[~]${NC} No strong protection signatures detected"
fi

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
    cat > "$OUTPUT_DIR/protection-map.md" << EOF
# Protection Map

**Scan date**: $(date '+%Y-%m-%d %H:%M:%S')
**Source**: $SOURCE_DIR
**App package**: ${APP_PACKAGE:-unknown}
**Protections detected**: $PROTECTION_COUNT

$PROTECTION_MD
EOF

    cat > "$OUTPUT_DIR/protection-map.json" << EOF
{
  "scan_date": "$(date '+%Y-%m-%d %H:%M:%S')",
  "source": "$(json_escape "$SOURCE_DIR")",
  "app_package": "$(json_escape "${APP_PACKAGE:-}")",
  "protections_detected": $PROTECTION_COUNT,
  "protections": [
$JSON_ITEMS
  ]
}
EOF

    echo "Artifacts written to:"
    echo "  $OUTPUT_DIR/protection-map.md"
    echo "  $OUTPUT_DIR/protection-map.json"
fi
