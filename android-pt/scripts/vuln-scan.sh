#!/usr/bin/env bash
# vuln-scan.sh - Automated vulnerability scanner for decompiled Android apps
# Usage: vuln-scan.sh <decompiled_directory> [--output findings/] [--app-package com.example.app] [--no-filter]
#
# Scans for: exported components, WebView issues, intent vulnerabilities,
# crypto weaknesses, storage issues, logging, PendingIntent, tapjacking, etc.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
SOURCE_DIR="${1:-.}"
OUTPUT_DIR=""
APP_PACKAGE=""
NO_FILTER=false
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
        --no-filter)
            NO_FILTER=true
            shift
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: vuln-scan.sh <decompiled_directory> [--output findings/] [--app-package pkg]"
    exit 1
fi

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
fi

RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

FINDING_NUM=0
CRITICAL=0
HIGH=0
MEDIUM=0
LOW=0
INFO=0


# Auto-detect app package from AndroidManifest.xml if not specified
if [ -z "$APP_PACKAGE" ]; then
    MANIFEST_DETECT=$(find "$SOURCE_DIR" -name "AndroidManifest.xml" -not -path '*/original/*' -print -quit 2>/dev/null || true)
    if [ -n "$MANIFEST_DETECT" ] && [ -f "$MANIFEST_DETECT" ]; then
        APP_PACKAGE=$(grep -o 'package="[^"]*"' "$MANIFEST_DETECT" 2>/dev/null | head -1 | sed 's/package="\(.*\)"/\1/' || true)
    fi
fi

# Convert package to path for filtering (com.example.app -> com/example/app)
APP_PACKAGE_PATH=""
APP_PACKAGE_SCOPE_REGEX=""
if [ -n "$APP_PACKAGE" ] && ! $NO_FILTER; then
    APP_PACKAGE_PATH=$(echo "$APP_PACKAGE" | tr '.' '/')
    APP_PACKAGE_SCOPE_REGEX="(^|/)${APP_PACKAGE_PATH}/"
fi

echo "=== Android PT - Automated Vulnerability Scanner ==="
echo "Scanning: $SOURCE_DIR"
if [ -n "$APP_PACKAGE" ]; then
    echo "App package: $APP_PACKAGE"
    if [ -n "$APP_PACKAGE_PATH" ]; then
        echo -e "Filter: ${GREEN}app-code only${NC} (use --no-filter for all code)"
    fi
fi
echo ""

# Helper: search for pattern and report
# Args: severity title masvs pattern description [include_flags] [exclude_pattern] [app_only] [confidence] [exploitability]
scan_vuln() {
    local severity="$1"    # CRITICAL, HIGH, MEDIUM, LOW, INFO
    local title="$2"
    local masvs="$3"
    local pattern="$4"
    local description="$5"
    local include_flags="${6:---include=*.java --include=*.kt --include=*.xml}"
    local exclude_pattern="${7:-}"
    local app_only="${8:-true}"  # filter to app package by default
    local confidence="${9:-MEDIUM}"
    local exploitability="${10:-REMOTE_INTERACTION}"

    local results
    # Build grep arguments as an array to avoid eval
    local -a grep_args=(-rn)
    # Split include_flags into individual arguments
    for flag in $include_flags; do
        grep_args+=("$flag")
    done
    grep_args+=(-iE "$pattern" "$SOURCE_DIR")
    # Scope before truncation. Otherwise common library hits can fill the first
    # 30 lines and hide the actual first-party match.
    if [ -n "$APP_PACKAGE_PATH" ] && [ "$app_only" = "true" ]; then
        results=$(grep "${grep_args[@]}" 2>/dev/null | grep -E "$APP_PACKAGE_SCOPE_REGEX|/resources/|/res/|/assets/|AndroidManifest\.xml" \
            | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -30 || true)
    else
        results=$(grep "${grep_args[@]}" 2>/dev/null \
            | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -30 || true)
    fi

    # Apply exclude pattern if specified
    if [ -n "$results" ] && [ -n "$exclude_pattern" ]; then
        local pre_exclude_count
        pre_exclude_count=$(echo "$results" | wc -l)
        results=$(echo "$results" | grep -vE "$exclude_pattern" || true)
        # If exclude removed some results, the pattern is precise - boost confidence
        if [ -n "$results" ]; then
            local post_exclude_count
            post_exclude_count=$(echo "$results" | wc -l)
            if [ "$post_exclude_count" -lt "$pre_exclude_count" ] && [ "$confidence" = "MEDIUM" ]; then
                confidence="HIGH"
            fi
        fi
    fi

    # Limit output after filtering
    if [ -n "$results" ]; then
        results=$(echo "$results" | head -15)
    fi

    if [ -n "$results" ]; then
        FINDING_NUM=$((FINDING_NUM + 1))
        COUNT=$(echo "$results" | wc -l)

        case "$severity" in
            CRITICAL) CRITICAL=$((CRITICAL + 1)); COLOR="$RED" ;;
            HIGH) HIGH=$((HIGH + 1)); COLOR="$RED" ;;
            MEDIUM) MEDIUM=$((MEDIUM + 1)); COLOR="$YELLOW" ;;
            LOW) LOW=$((LOW + 1)); COLOR="$YELLOW" ;;
            INFO) INFO=$((INFO + 1)); COLOR="$CYAN" ;;
            *) COLOR="$NC" ;;
        esac

        android_pt_calculate_risk "$severity" "$exploitability" "$confidence"

        echo -e "${COLOR}[$severity]${NC} $title ($COUNT match(es)) - $masvs [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$results" | while read -r line; do
            echo "  $line"
        done || true
        echo ""

        local status_text="Suspected (requires manual verification)"
        # Risk score and validation status are independent dimensions. A low
        # exploitability score must not silently turn an unvalidated detector hit
        # into an informational observation.
        if [ "$severity" = "INFO" ]; then
            status_text="Informational - requires manual verification"
        fi

        # Write finding file if output dir specified
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-$(echo "$title" | tr ' ' '-' | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-').md"
            cat > "$FINDING_FILE" << FINDING_EOF
## $title

**Type**: Finding
**MASVS Control**: $masvs
**Severity**: $severity
**Status**: $status_text
**Confidence**: $confidence
**Exploitability**: $exploitability
**Risk Score**: $RISK_SCORE ($RISK_CLASS)

### Description
$description

### Evidence
\`\`\`
$(echo "$results" | head -10)
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Refer to OWASP MASVS $masvs guidance.
FINDING_EOF
        fi
    fi
}


# ============================================================
# MANIFEST ANALYSIS (not filtered by app package - manifest is always relevant)
# ============================================================
echo "=== Manifest Analysis ==="

# Deterministic manifest selection. `find -print -quit` returns whichever entry
# the filesystem yields first, so on a tree holding both decompiler outputs the
# analysed manifest used to vary between runs. apktool's decoded manifest is the
# canonical one; jadx's resource copy is the fallback.
select_manifest() {
    local candidate
    for candidate in \
        "$(find "$SOURCE_DIR" -path '*/apktool-output/AndroidManifest.xml' -print -quit 2>/dev/null || true)" \
        "$(find "$SOURCE_DIR" -path '*/jadx-output/resources/AndroidManifest.xml' -print -quit 2>/dev/null || true)" \
        "$(find "$SOURCE_DIR" -name 'AndroidManifest.xml' -not -path '*/original/*' -print -quit 2>/dev/null || true)"
    do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    # Explicit success with no output: the caller assigns this in a command
    # substitution, and a non-zero status there would abort the script under
    # `set -e` instead of reaching the "manifest not found" branch.
    return 0
}

MANIFEST=$(select_manifest)
MANIFEST_AUDIT_OK=false
if [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ]; then
    # Structured manifest + Network Security Config audit. This supersedes the
    # attribute-counting detectors further down for component export and SDK
    # baseline: a grep cannot see an implicitly exported component, cannot tell an
    # export that a permission guards from one that does not, and cannot read the
    # SDK versions that apktool moves out of the manifest into apktool.yml.
    if command -v python3 >/dev/null 2>&1; then
        MANIFEST_AUDIT_TSV=$(mktemp)
        AUDIT_ARGS=(--manifest "$MANIFEST" --tree "$SOURCE_DIR")
        APKTOOL_YML=$(find "$SOURCE_DIR" -name 'apktool.yml' -print -quit 2>/dev/null || true)
        if [ -n "$APKTOOL_YML" ] && [ -f "$APKTOOL_YML" ]; then
            AUDIT_ARGS+=(--apktool-yml "$APKTOOL_YML")
        fi
        if python3 "$SCRIPT_DIR/lib/manifest_audit.py" "${AUDIT_ARGS[@]}" > "$MANIFEST_AUDIT_TSV" 2>/dev/null; then
            MANIFEST_AUDIT_OK=true
            while IFS=$'\t' read -r a_sev a_title a_masvs a_conf a_expl a_status a_desc a_evid a_remed; do
                [ -n "$a_title" ] || continue
                # Decode the embedded-newline separator the auditor emits.
                android_pt_report_finding "$a_sev" "$a_title" "$a_masvs" "$a_conf" "$a_expl" "$a_status" \
                    "${a_desc//$'\x1f'/$'\n'}" "${a_evid//$'\x1f'/$'\n'}" "${a_remed//$'\x1f'/$'\n'}"
            done < "$MANIFEST_AUDIT_TSV"
        else
            echo -e "${YELLOW}[~]${NC} Structured manifest audit failed; falling back to attribute matching"
            echo ""
        fi
        rm -f "$MANIFEST_AUDIT_TSV"
    else
        echo -e "${YELLOW}[~]${NC} python3 unavailable; manifest export and SDK analysis limited to attribute matching"
        echo ""
    fi

    # Debuggable flag
    if grep -q 'android:debuggable="true"' "$MANIFEST" 2>/dev/null; then
        FINDING_NUM=$((FINDING_NUM + 1)); CRITICAL=$((CRITICAL + 1))
        android_pt_calculate_risk "CRITICAL" "REMOTE_NO_INTERACTION" "CONFIRMED"
        echo -e "${RED}[CRITICAL]${NC} Application is debuggable - MASVS-RESILIENCE-4 [Risk: $RISK_SCORE $RISK_CLASS]"
        grep -n 'android:debuggable' "$MANIFEST" | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-debuggable-application.md"
            cat > "$FINDING_FILE" << DEBUGGABLE_EOF
## Application is Debuggable

**Type**: Finding
**MASVS Control**: MASVS-RESILIENCE-4
**Severity**: CRITICAL
**Confidence**: CONFIRMED
**Exploitability**: REMOTE_NO_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Confirmed

### Description
The android:debuggable flag is set to true in the manifest. This allows any user to attach a debugger to the process, inspect memory, and modify application behavior at runtime.

### Evidence
\`\`\`
$(grep -n 'android:debuggable' "$MANIFEST")
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Set \`android:debuggable="false"\` in the release build. Ensure build configurations enforce this.
DEBUGGABLE_EOF
        fi
    fi

    # Backup enabled
    if grep -q 'android:allowBackup="true"' "$MANIFEST" 2>/dev/null; then
        FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
        android_pt_calculate_risk "HIGH" "LOCAL_PHYSICAL" "HIGH"
        echo -e "${RED}[HIGH]${NC} Backup enabled - review backup data exposure risk - MASVS-STORAGE-2 [Risk: $RISK_SCORE $RISK_CLASS]"
        grep -n 'android:allowBackup' "$MANIFEST" | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-backup-enabled.md"
            cat > "$FINDING_FILE" << BACKUP_EOF
## Backup Enabled

**Type**: Finding
**MASVS Control**: MASVS-STORAGE-2
**Severity**: HIGH
**Confidence**: HIGH
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
The android:allowBackup flag is set to true. This increases the risk of sensitive data exposure through platform backup and migration mechanisms if application data is not properly excluded or encrypted.

### Evidence
\`\`\`
$(grep -n 'android:allowBackup' "$MANIFEST")
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Set \`android:allowBackup="false"\` for high-sensitivity apps or explicitly exclude sensitive data from backup flows. Ensure secrets and tokens remain encrypted at rest.
BACKUP_EOF
        fi
    fi

    # Cleartext traffic
    if grep -q 'android:usesCleartextTraffic="true"' "$MANIFEST" 2>/dev/null; then
        FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
        android_pt_calculate_risk "HIGH" "REMOTE_NO_INTERACTION" "HIGH"
        echo -e "${RED}[HIGH]${NC} Cleartext HTTP traffic allowed - MASVS-NETWORK-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        grep -n 'android:usesCleartextTraffic' "$MANIFEST" | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-cleartext-traffic.md"
            cat > "$FINDING_FILE" << CLEARTEXT_EOF
## Cleartext HTTP Traffic Allowed

**Type**: Finding
**MASVS Control**: MASVS-NETWORK-1
**Severity**: HIGH
**Confidence**: HIGH
**Exploitability**: REMOTE_NO_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
The android:usesCleartextTraffic flag is set to true in the manifest. All network traffic may be sent unencrypted, allowing interception by attackers on the same network.

### Evidence
\`\`\`
$(grep -n 'android:usesCleartextTraffic' "$MANIFEST")
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Set \`android:usesCleartextTraffic="false"\` and configure a Network Security Config that disallows cleartext traffic.
CLEARTEXT_EOF
        fi
    fi

    # No network security config
    if ! grep -q 'android:networkSecurityConfig' "$MANIFEST" 2>/dev/null; then
        FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
        android_pt_calculate_risk "INFO" "REMOTE_INTERACTION" "MEDIUM"
        echo -e "${CYAN}[INFO]${NC} No network security config defined - observation for manual correlation - MASVS-NETWORK-2 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "  No android:networkSecurityConfig attribute found in manifest"
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-no-network-security-config.md"
            cat > "$FINDING_FILE" << NSC_EOF
## No Network Security Config Defined

**Type**: Observation
**MASVS Control**: MASVS-NETWORK-2
**Severity**: INFO
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Observation - correlate with cleartext traffic or pinning requirements

### Description
No android:networkSecurityConfig attribute found in the manifest. Without a custom Network Security Config, the app uses default system trust anchors and cannot enforce certificate pinning declaratively.

### Evidence
\`\`\`
No android:networkSecurityConfig attribute found in $MANIFEST
\`\`\`

### Impact
This is an observation only. It becomes security-relevant when correlated with cleartext traffic, missing required pinning, or overly broad trust anchors.

### Remediation
Add a \`network_security_config.xml\` with certificate pinning and cleartext traffic restrictions.
NSC_EOF
        fi
    fi

    # Exported components. Fallback only: this counts android:exported="true"
    # without distinguishing a permission-guarded export from an unguarded one and
    # never sees an implicit export, so the structured audit replaces it whenever
    # python3 is available.
    EXPORTED=0
    if ! $MANIFEST_AUDIT_OK; then
        EXPORTED=$(grep -c 'android:exported="true"' "$MANIFEST" 2>/dev/null) || EXPORTED=0
    fi
    if [ "$EXPORTED" -gt 0 ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
        android_pt_calculate_risk "MEDIUM" "REMOTE_INTERACTION" "MEDIUM"
        echo -e "${YELLOW}[MEDIUM]${NC} $EXPORTED exported component(s) found - MASVS-PLATFORM-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        grep -n 'android:exported="true"' "$MANIFEST" | head -10 | while read -r l; do echo "  $l"; done || true
        echo "  Review each for unauthorized access, intent injection, data leakage"
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-exported-components.md"
            cat > "$FINDING_FILE" << EXPORTED_EOF
## Exported Components

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-1
**Severity**: MEDIUM
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
$EXPORTED exported component(s) found in the manifest. Exported components can be accessed by any app on the device, potentially allowing unauthorized access, intent injection, or data leakage.

### Evidence
\`\`\`
$(grep -n 'android:exported="true"' "$MANIFEST" | head -10)
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Review each exported component. Set \`android:exported="false"\` unless external access is required. Add permission checks for necessary exports.
EXPORTED_EOF
        fi
    fi

    # Custom scheme deep links (hijackable) - filter out http/https schemes
    CUSTOM_SCHEMES=$(grep 'android:scheme=' "$MANIFEST" 2>/dev/null | grep -v 'scheme="http"' | grep -v 'scheme="https"' | head -5 || true)
    if [ -n "$CUSTOM_SCHEMES" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
        android_pt_calculate_risk "MEDIUM" "REMOTE_INTERACTION" "MEDIUM"
        echo -e "${YELLOW}[MEDIUM]${NC} Custom URI scheme deep links (hijackable) - MASVS-PLATFORM-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$CUSTOM_SCHEMES" | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-custom-uri-schemes.md"
            cat > "$FINDING_FILE" << SCHEME_EOF
## Custom URI Scheme Deep Links

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-1
**Severity**: MEDIUM
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
Custom URI schemes found in the manifest. Any app can register the same scheme and intercept deep links intended for this application.

### Evidence
\`\`\`
$(echo "$CUSTOM_SCHEMES" | head -10)
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Migrate to Android App Links with \`android:autoVerify="true"\` and configure Digital Asset Links.
SCHEME_EOF
        fi
    fi

    # Deep Link Hijacking - BROWSABLE intent-filter without autoVerify
    BROWSABLE_INTENTS=$(awk '/<intent-filter/{block=""} /<intent-filter/,/<\/intent-filter>/{block=block $0 "\n"} /<\/intent-filter>/{if(block ~ /BROWSABLE/ && block !~ /autoVerify[[:space:]]*=[[:space:]]*"true"/) print block}' "$MANIFEST" 2>/dev/null || true)
    if [ -n "$BROWSABLE_INTENTS" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
        android_pt_calculate_risk "HIGH" "REMOTE_INTERACTION" "HIGH"
        echo -e "${RED}[HIGH]${NC} Deep Link Hijacking - unverified BROWSABLE intent-filters - MASVS-PLATFORM-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$BROWSABLE_INTENTS" | grep -E "(scheme|host|path)" | head -10 | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-deep-link-hijacking.md"
            cat > "$FINDING_FILE" << DEEPLINK_EOF
## Deep Link Hijacking

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-1
**Severity**: HIGH
**Confidence**: HIGH
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
BROWSABLE intent-filters found without autoVerify="true". A malicious app could register the same scheme/host and intercept deep links intended for this app.

### Evidence
\`\`\`
$(echo "$BROWSABLE_INTENTS" | head -20)
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Add \`android:autoVerify="true"\` to intent-filters and configure Digital Asset Links (/.well-known/assetlinks.json).
DEEPLINK_EOF
        fi
    fi

    # Task Hijacking
    TASK_HIJACK=$(grep -n 'taskAffinity\|launchMode="singleTask"\|launchMode="singleInstance"' "$MANIFEST" 2>/dev/null | head -10 || true)
    if [ -n "$TASK_HIJACK" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
        android_pt_calculate_risk "MEDIUM" "REMOTE_INTERACTION" "MEDIUM"
        echo -e "${YELLOW}[MEDIUM]${NC} Task Hijacking Risk - custom taskAffinity or singleTask/singleInstance - MASVS-PLATFORM-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$TASK_HIJACK" | while read -r l; do echo "  $l"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-task-hijacking.md"
            cat > "$FINDING_FILE" << TASK_EOF
## Task Hijacking Risk

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-1
**Severity**: MEDIUM
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
Activities with custom taskAffinity or singleTask/singleInstance launch mode may be vulnerable to task hijacking (StrandHogg-style attacks).

### Evidence
\`\`\`
$(echo "$TASK_HIJACK" | head -10)
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Avoid custom taskAffinity values. Use \`launchMode="standard"\` unless specifically required. Set \`taskAffinity=""\` to prevent association with other tasks.
TASK_EOF
        fi
    fi

    # Low targetSdkVersion. Fallback only: apktool moves <uses-sdk> into apktool.yml,
    # so reading the manifest alone silently finds nothing on an apktool tree. The
    # structured audit reads both sources and also evaluates minSdkVersion.
    # head -1 guards against multiple matches (merged/duplicate manifests) which
    # would otherwise break the integer comparison and skip the finding.
    TARGET_SDK=""
    if ! $MANIFEST_AUDIT_OK; then
        TARGET_SDK=$(grep -o 'android:targetSdkVersion="[0-9]*"' "$MANIFEST" 2>/dev/null | grep -o '[0-9]*' | head -1 || true)
    fi
    if [ -n "$TARGET_SDK" ] && [ "$TARGET_SDK" -lt 33 ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
        android_pt_calculate_risk "MEDIUM" "LOCAL_PHYSICAL" "HIGH"
        echo -e "${YELLOW}[MEDIUM]${NC} Low targetSdkVersion ($TARGET_SDK < 33) - MASVS-CODE-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "  App misses security enforcements from newer Android versions"
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-low-target-sdk.md"
            cat > "$FINDING_FILE" << SDK_EOF
## Low targetSdkVersion

**Type**: Finding
**MASVS Control**: MASVS-CODE-1
**Severity**: MEDIUM
**Confidence**: HIGH
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
The application targets SDK version $TARGET_SDK (< 33). This means the app misses security enforcements introduced in newer Android versions.

### Impact
To be determined after manual verification.

### Remediation
Update targetSdkVersion to 33 or higher to benefit from the latest platform security features.
SDK_EOF
        fi
    fi

    # MASVS-PRIVACY-1 - Dangerous permissions count
    DANGEROUS_PERMS=$(grep -oE '(CAMERA|ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION|READ_CONTACTS|WRITE_CONTACTS|READ_SMS|SEND_SMS|RECEIVE_SMS|READ_PHONE_STATE|CALL_PHONE|RECORD_AUDIO|READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE|READ_CALENDAR|WRITE_CALENDAR|READ_CALL_LOG|WRITE_CALL_LOG|BODY_SENSORS|ACCESS_BACKGROUND_LOCATION)' "$MANIFEST" 2>/dev/null | sort -u || true)
    if [ -n "$DANGEROUS_PERMS" ]; then
        PERM_COUNT=$(echo "$DANGEROUS_PERMS" | wc -l)
        FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
        android_pt_calculate_risk "INFO" "LOCAL_PHYSICAL" "HIGH"
        echo -e "${CYAN}[INFO]${NC} $PERM_COUNT dangerous permission(s) requested - MASVS-PRIVACY-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$DANGEROUS_PERMS" | while read -r p; do echo "  $p"; done || true
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-dangerous-permissions.md"
            cat > "$FINDING_FILE" << PERM_EOF
## Dangerous Permissions Requested

**Type**: Finding
**MASVS Control**: MASVS-PRIVACY-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Informational - requires manual verification

### Description
The application requests $PERM_COUNT dangerous permission(s) that grant access to sensitive user data or device features.

### Evidence
$(echo "$DANGEROUS_PERMS" | while read -r p; do echo "- $p"; done)

### Impact
To be determined after manual verification.

### Remediation
Review each permission for necessity. Apply the principle of least privilege. Request permissions at runtime only when needed.
PERM_EOF
        fi
    fi
else
    echo -e "${YELLOW}[~]${NC} AndroidManifest.xml not found in scan directory"
    echo ""
fi

# ============================================================
# CODE VULNERABILITY PATTERNS
# ============================================================
echo "=== WebView Security ==="
JAVA_KT="--include=*.java --include=*.kt"

scan_vuln "HIGH" "JavaScript Interface in WebView" "MASVS-PLATFORM-2" \
    "addJavascriptInterface" \
    "WebView exposes Java/Kotlin objects to JavaScript via addJavascriptInterface. On API < 17, all public methods are accessible including reflection-based code execution." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "JavaScript Enabled in WebView" "MASVS-PLATFORM-2" \
    "setJavaScriptEnabled\s*\(\s*true" \
    "JavaScript is enabled in WebView. Combined with untrusted content loading, this enables XSS and potentially RCE (with addJavascriptInterface)." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_INTERACTION"

scan_vuln "HIGH" "WebView Universal File Access" "MASVS-PLATFORM-2" \
    "setAllowUniversalAccessFromFileURLs\s*\(\s*true" \
    "WebView allows universal access from file:// URLs. JavaScript loaded from a file:// URL can access any origin, enabling cross-origin data theft." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_NO_INTERACTION"

scan_vuln "HIGH" "WebView File Access from File URLs" "MASVS-PLATFORM-2" \
    "setAllowFileAccessFromFileURLs\s*\(\s*true" \
    "WebView allows file:// URLs to access other file:// URLs. This enables local file exfiltration via JavaScript." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_NO_INTERACTION"

scan_vuln "HIGH" "WebView Mixed Content Always Allowed" "MASVS-NETWORK-1" \
    "setMixedContentMode\s*\(\s*(0|[A-Za-z0-9_.]*MIXED_CONTENT_ALWAYS_ALLOW)" \
    "WebView is configured with MIXED_CONTENT_ALWAYS_ALLOW, so a page served over HTTPS may load scripts, stylesheets and frames over plaintext HTTP. An attacker on the network path can inject content into the secure origin, which defeats the transport protection of the page itself." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_NO_INTERACTION"

scan_vuln "MEDIUM" "WebView SSL Error Override" "MASVS-NETWORK-1" \
    "[A-Za-z][A-Za-z0-9_]*\.proceed\s*\(\s*\)" \
    "WebView overrides SSL error handling and proceeds despite certificate errors. This allows man-in-the-middle attacks on WebView content." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_NO_INTERACTION"

scan_vuln "MEDIUM" "WebView Remote Debugging Enabled" "MASVS-RESILIENCE-4" \
    "setWebContentsDebuggingEnabled\s*\(\s*true" \
    "WebView remote debugging is enabled. An attacker with USB access can inspect WebView contents, execute JavaScript, and extract sensitive data via Chrome DevTools." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "HIGH" "WebView HTML Injection Surface" "MASVS-PLATFORM-2" \
    "loadData\s*\(\s*[A-Za-z_\$][A-Za-z0-9_\$]*|loadDataWithBaseURL\s*\(" \
    "WebView renders HTML from a variable or base-URL API. Trace the HTML source and encoding; untrusted QR, Intent, file, or network data may enable script injection." \
    "$JAVA_KT" "htmlEncode|escapeHtml|sanitize|Jsoup\.clean" "true" "MEDIUM" "REMOTE_INTERACTION"

# WebView loading an Intent-controlled URL. Single-line grep can't connect the URL's
# source to the loadUrl() call when a variable is used, so flag files that both call
# loadUrl(...) and read a URL/data from the incoming Intent (arbitrary URL/file load,
# credential phishing, or XSS with a JS bridge). Not gated on app package, so it also
# runs in the full-scan pipeline.
WV_FILES=""
while IFS= read -r wv_f; do
    [ -z "$wv_f" ] && continue
    if grep -qE 'getStringExtra|getQueryParameter|getDataString|getIntent\(\)\.getData' "$wv_f" 2>/dev/null; then
        WV_FILES="${WV_FILES:+$WV_FILES
}$wv_f"
    fi
done < <(grep -rlE --include="*.java" --include="*.kt" 'loadUrl\s*\(' "$SOURCE_DIR" 2>/dev/null || true)
# Narrow to app code when a package filter is available.
if [ -n "$WV_FILES" ] && [ -n "$APP_PACKAGE_PATH" ]; then
    WV_FILES=$(echo "$WV_FILES" | grep -E "$APP_PACKAGE_SCOPE_REGEX" || true)
fi
if [ -n "$WV_FILES" ]; then
    FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
    android_pt_calculate_risk "HIGH" "REMOTE_INTERACTION" "MEDIUM"
    WV_COUNT=$(echo "$WV_FILES" | grep -c . )
    echo -e "${RED}[HIGH]${NC} WebView Loads Intent-Controlled URL ($WV_COUNT file(s)) - MASVS-PLATFORM-2 [Risk: $RISK_SCORE $RISK_CLASS]"
    echo "$WV_FILES" | head -5 | while read -r l; do echo "  $l"; done
    echo ""
    if [ -n "$OUTPUT_DIR" ]; then
        FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-webview-untrusted-url.md"
        cat > "$FINDING_FILE" << WVURL_EOF
## WebView Loads Intent-Controlled URL

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-2
**Severity**: HIGH
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (confirm the loaded URL derives from the Intent)

### Description
One or more components call \`WebView.loadUrl()\` and also read a URL or data from the
incoming Intent (\`getStringExtra\`, \`getQueryParameter\`, \`getDataString\`, or
\`getIntent().getData\`). If an exported component loads an attacker-supplied URL, an
attacker can force the WebView to load arbitrary content - enabling local file
exfiltration (with file access), credential phishing, or XSS/RCE when a JavaScript
interface is exposed.

### Evidence
Files calling loadUrl() that also read data from the Intent:
$(echo "$WV_FILES" | head -10)

### Impact
If the loaded URL is attacker-controlled and the activity is exported, an attacker can
load a malicious page in the app's WebView context. Combined with file access or a
JavaScript bridge this can lead to file theft or code execution.

### Remediation
Never pass Intent-derived data directly to \`loadUrl()\`. Validate the URL against an
allowlist of trusted hosts and schemes, reject \`file://\`/\`content://\` unless required,
disable file access (\`setAllowFileAccess(false)\`), and remove unnecessary JavaScript
interfaces. Prefer not exporting WebView-hosting activities.
WVURL_EOF
    fi
fi

echo "=== Intent Security ==="

scan_vuln "HIGH" "Intent Redirection" "MASVS-PLATFORM-1" \
    "getParcelableExtra.*[Ii]ntent|getIntent\(\)\.getParcelableExtra" \
    "Component reads an Intent from extras, potentially forwarding it to arbitrary components. This allows attackers to access non-exported components via an exported one." \
    "$JAVA_KT" "" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "Mutable PendingIntent" "MASVS-PLATFORM-1" \
    "FLAG_MUTABLE|PendingIntent\.(getActivity|getBroadcast|getService)" \
    "PendingIntent usage detected. If mutable with implicit intent (on API < 34), it can be intercepted by malicious apps." \
    "$JAVA_KT" "" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "Implicit Broadcast with Sensitive Data" "MASVS-PLATFORM-1" \
    "sendBroadcast\(|sendOrderedBroadcast\(" \
    "App sends broadcasts. If implicit (no explicit component) and containing sensitive data, any app can receive them." \
    "$JAVA_KT" "LocalBroadcastManager" "true" "MEDIUM" "REMOTE_INTERACTION"

# Implicit Intent Leak: find files with both implicit Intent creation AND putExtra
# (grep single-line can't span lines, so we find files matching both patterns)
if [ -n "$APP_PACKAGE_PATH" ]; then
    VULN_FILES=""
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if grep -q "putExtra" "$f" 2>/dev/null && ! grep -qE "setComponent|setClass|setPackage|setClassName" "$f" 2>/dev/null; then
            VULN_FILES="${VULN_FILES:+$VULN_FILES
}$f"
        fi
    done < <(grep -rl --include="*.java" --include="*.kt" -E "new\s+Intent\s*\(" "$SOURCE_DIR" 2>/dev/null | grep -E "$APP_PACKAGE_SCOPE_REGEX" || true)

    if [ -n "$VULN_FILES" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
        android_pt_calculate_risk "MEDIUM" "REMOTE_INTERACTION" "MEDIUM"
        VULN_COUNT=$(echo "$VULN_FILES" | wc -l)
        echo -e "${YELLOW}[MEDIUM]${NC} Implicit Intent with Sensitive Data ($VULN_COUNT file(s)) - MASVS-PLATFORM-1 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "$VULN_FILES" | head -5 | while read -r l; do echo "  $l"; done
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-implicit-intent-leak.md"
            cat > "$FINDING_FILE" << IMPL_EOF
## Implicit Intent with Sensitive Data

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-1
**Severity**: MEDIUM
**Confidence**: MEDIUM
**Exploitability**: REMOTE_INTERACTION
**Risk Score**: $RISK_SCORE ($RISK_CLASS)

### Description
Implicit intents with putExtra may leak sensitive data to unintended recipients. Use explicit intents (setComponent/setClass/setPackage) for sensitive data.

### Evidence
$(echo "$VULN_FILES" | head -10)

### Impact
To be determined after manual verification.

### Remediation
Use explicit intents with \`setComponent()\`, \`setClass()\`, or \`setPackage()\` when sending sensitive data via extras.
IMPL_EOF
        fi
    fi
fi

echo "=== Crypto Weaknesses ==="

scan_vuln "HIGH" "Hardcoded Encryption Key" "MASVS-CRYPTO-2" \
    "SecretKeySpec\s*\(" \
    "SecretKeySpec is used, which may indicate hardcoded encryption keys extractable from the APK." \
    "$JAVA_KT" "" "true" "MEDIUM" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "ECB Mode Encryption" "MASVS-CRYPTO-1" \
    "AES/ECB|DES/ECB|Cipher\.getInstance\s*\(\s*\"AES\"\s*\)" \
    "ECB mode encryption detected. ECB does not hide data patterns and is considered insecure. Cipher.getInstance(\"AES\") defaults to AES/ECB." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "Static Initialization Vector" "MASVS-CRYPTO-1" \
    "IvParameterSpec\s*\(\s*(new\s+byte|\")" \
    "Static IV detected in crypto operations. IV reuse breaks the security of CBC and GCM modes." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "Weak Hash Algorithm (MD5)" "MASVS-CRYPTO-1" \
    "MessageDigest\.getInstance\s*\(\s*\"MD5\"" \
    "MD5 hash algorithm is used. MD5 is cryptographically broken and should not be used for security purposes." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "LOW" "Weak Hash Algorithm (SHA-1)" "MASVS-CRYPTO-1" \
    "MessageDigest\.getInstance\s*\(\s*\"SHA-?1\"" \
    "SHA-1 hash algorithm is used. SHA-1 has known collision attacks and should be replaced with SHA-256+." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "DES/3DES Encryption" "MASVS-CRYPTO-1" \
    "Cipher\.getInstance\s*\(\s*\"(DES|DESede|Blowfish)" \
    "Weak/deprecated cipher algorithm detected. DES, 3DES, and Blowfish should be replaced with AES-GCM." \
    "$JAVA_KT" "" "true" "HIGH" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "Insecure Random Number Generator" "MASVS-CRYPTO-1" \
    "new\s+Random\s*\(|Math\.random\s*\(" \
    "java.util.Random or Math.random() used instead of SecureRandom. These PRNGs are predictable and must not be used for security-sensitive operations." \
    "$JAVA_KT" "SecureRandom|import\s+java\.security" "true" "MEDIUM" "LOCAL_PHYSICAL"

echo "=== Data Storage ==="

scan_vuln "LOW" "Unencrypted SQLite Database Usage" "MASVS-STORAGE-1" \
    "extends\s+SQLiteOpenHelper|openOrCreateDatabase\s*\(" \
    "The app creates a standard SQLite database. Determine whether sensitive records are stored without application-layer encryption; SQLite is not encrypted by default." \
    "$JAVA_KT" "SQLCipher|net\.sqlcipher|SupportFactory" "true" "MEDIUM" "LOCAL_ROOT"

scan_vuln "LOW" "Sensitive Temporary File Surface" "MASVS-STORAGE-1" \
    "File\.createTempFile\s*\(|getExternalCacheDir\s*\(" \
    "Temporary or cache files are created. Verify whether sensitive data is written and whether permissions, lifecycle, and backup behavior expose it." \
    "$JAVA_KT" "deleteOnExit|EncryptedFile" "true" "MEDIUM" "LOCAL_PHYSICAL"

scan_vuln "CRITICAL" "World-Readable/Writable File" "MASVS-STORAGE-1" \
    "MODE_WORLD_(READABLE|WRITEABLE|WRITABLE)" \
    "File or SharedPreferences created with world-readable/writable permissions. Any app on the device can read/modify this data." \
    "$JAVA_KT" "" "true" "CONFIRMED" "REMOTE_NO_INTERACTION"

scan_vuln "MEDIUM" "Sensitive Data in Logs" "MASVS-STORAGE-2" \
    "Log\.(d|v|i|w|e)\s*\(\s*\"[^\"]*\"\s*,\s*[^)]*([Pp]assword|[Tt]oken|[Ss]ecret|[Kk]ey|[Cc]redit|[Ss]sn|[Cc]ard)" \
    "Potentially sensitive data written to logcat. On rooted devices or via ADB, logcat is readable by any process." \
    "$JAVA_KT" "" "true" "MEDIUM" "LOCAL_PHYSICAL"

scan_vuln "MEDIUM" "External Storage Usage" "MASVS-STORAGE-1" \
    "getExternalFilesDir|getExternalStorageDirectory|EXTERNAL_STORAGE" \
    "App writes to external storage. On older Android versions, this data is readable by other apps." \
    "$JAVA_KT" "ContextCompat|FileProvider" "true" "MEDIUM" "LOCAL_PHYSICAL"

scan_vuln "LOW" "Clipboard Usage" "MASVS-STORAGE-2" \
    "setPrimaryClip|getPrimaryClip" \
    "App uses the clipboard. Sensitive data in clipboard can be read by other apps (on Android < 12, any app; on 12+, system shows a toast)." \
    "$JAVA_KT" "^.*import " "true" "MEDIUM" "LOCAL_PHYSICAL"

echo "=== Network Security ==="

scan_vuln "HIGH" "Trust-All Certificate Verifier" "MASVS-NETWORK-1" \
    "checkServerTrusted\s*\([^)]*\)\s*\{(\s*//[^\n]*)?\s*\}|ALLOW_ALL_HOSTNAME_VERIFIER|allHostsValid|trustAllCerts" \
    "Custom TrustManager accepts all certificates without validation. This completely disables TLS security and enables MITM attacks." \
    "$JAVA_KT" "" "true" "HIGH" "REMOTE_NO_INTERACTION"

scan_vuln "MEDIUM" "Cleartext HTTP URLs" "MASVS-NETWORK-1" \
    "\"http://[a-zA-Z0-9]" \
    "Cleartext HTTP URLs found in code. Data sent over HTTP is not encrypted and can be intercepted." \
    "$JAVA_KT --include=*.xml --include=*.json" \
    "xmlns:|schemas\.android\.com|schemas\.xmlsoap\.org|www\.w3\.org|ns\.adobe\.com|xml\.org" "true" "MEDIUM" "REMOTE_NO_INTERACTION"

echo "=== Authentication ==="

scan_vuln "MEDIUM" "Biometric Without CryptoObject" "MASVS-AUTH-2" \
    "BiometricPrompt\.authenticate\s*\(\s*[^C]|authenticate\s*\(\s*promptInfo\s*\)" \
    "Biometric authentication may be event-based (without CryptoObject). Event-based biometric auth is bypassable via Frida." \
    "$JAVA_KT" "" "true" "MEDIUM" "LOCAL_PHYSICAL"

echo "=== IPC Security ==="

scan_vuln "MEDIUM" "Dynamically Registered Broadcast Receiver" "MASVS-PLATFORM-1" \
    "registerReceiver\s*\(" \
    "A broadcast receiver is registered at runtime. Verify sender permissions, export flags on modern Android, action unpredictability, and validation of attacker-controlled extras." \
    "$JAVA_KT" "RECEIVER_NOT_EXPORTED|registerReceiver\s*\([^,]+,[^,]+,[^n][^u][^l][^l]" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "Custom Content Provider Surface" "MASVS-PLATFORM-1" \
    "extends\s+ContentProvider" \
    "A custom ContentProvider is present. Correlate its manifest export/permission settings and verify URI, projection, selection, file path, and sensitive-data handling." \
    "$JAVA_KT" "androidx\.core\.content\.FileProvider" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Untrusted Content URI Read Surface" "MASVS-PLATFORM-1" \
    "openInputStream\s*\(\s*[A-Za-z_\$][A-Za-z0-9_\$]*\s*\)" \
    "The app opens a content URI supplied through a variable. Trace its origin and validate authority, scheme, grant flags, MIME type, and file handling to prevent arbitrary file theft or confused-deputy flows." \
    "$JAVA_KT" "takePersistableUriPermission|DocumentsContract|allowedAuthorities" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Potential SQL Injection in Raw Query" "MASVS-CODE-4" \
    "rawQuery\s*\(\s*[A-Za-z_\$][A-Za-z0-9_\$]*\s*,\s*null|rawQuery\s*\(\s*\"[^\"]*\"\s*\+" \
    "A raw SQL query is executed from a variable or concatenated string without selection arguments. Trace the variable to determine whether untrusted input reaches the query." \
    "$JAVA_KT" "rawQuery\s*\([^,]+,\s*new\s+String|selectionArgs" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Broad FileProvider Path Exposure" "MASVS-PLATFORM-1" \
    "<(root-path|external-path)[^>]*(path=\"/\"|path=\"\.\")" \
    "FileProvider exposes an overly broad root or external path. If URI grants can be influenced, unrelated application or device files may become shareable." \
    "--include=*.xml" "" "true" "HIGH" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Unsafe Foreign Package Code Loading" "MASVS-CODE-4" \
    "createPackageContext\s*\([^,]+,\s*(3|CONTEXT_INCLUDE_CODE\s*\|\s*CONTEXT_IGNORE_SECURITY)|DexClassLoader\s*\(" \
    "The app loads code or resources from another package or writable DEX path. Without strict signature and path validation this may permit arbitrary code execution." \
    "$JAVA_KT" "checkSignatures|SigningInfo|MessageDigest" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "Untrusted Activity Result Forwarding" "MASVS-PLATFORM-1" \
    "setResult\s*\([^,]+,\s*getIntent\s*\(\s*\)\s*\)" \
    "An activity returns its incoming Intent to the caller. If exported, attacker-controlled URI grants or extras may be reflected back across a trust boundary." \
    "$JAVA_KT" "setPackage|setComponent" "true" "HIGH" "REMOTE_INTERACTION"

scan_vuln "HIGH" "SQL Injection in Content Provider" "MASVS-CODE-4" \
    "rawQuery\s*\([^?]*\+|rawQuery\s*\(\s*\"SELECT.*\"\s*\+" \
    "Content Provider uses rawQuery with string concatenation instead of parameterized queries. This may allow SQL injection." \
    "$JAVA_KT" "" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "MEDIUM" "Content Provider Path Traversal" "MASVS-CODE-4" \
    "openFile\s*\(.*uri|ParcelFileDescriptor\.open\s*\(.*getLastPathSegment" \
    "Content Provider opens files based on URI path segments. Without validation, this may allow path traversal (../../)." \
    "$JAVA_KT" "FileProvider|androidx\." "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Fragment Injection in PreferenceActivity" "MASVS-PLATFORM-1" \
    "extends\s+PreferenceActivity|PreferenceActivity\s*\(" \
    "PreferenceActivity subclass found. On API < 19, exported PreferenceActivity is vulnerable to fragment injection, allowing arbitrary fragment loading." \
    "$JAVA_KT" "isValidFragment" "true" "MEDIUM" "REMOTE_INTERACTION"

scan_vuln "HIGH" "Zip Path Traversal (ZipSlip)" "MASVS-CODE-4" \
    "ZipEntry.*getName\s*\(|zipEntry\.getName|entry\.getName" \
    "ZipEntry.getName() used without path sanitization. Malicious ZIP files can write to arbitrary locations via ../../ path traversal." \
    "$JAVA_KT" "sanitize|canonical|normalize|contains\s*\(\s*\"\.\." "true" "MEDIUM" "REMOTE_INTERACTION"

echo "=== Resilience ==="

# Root detection status (informational)
ROOT_DETECT=$(grep -rl --include="*.java" --include="*.kt" -iE "(RootBeer|isRooted|isDeviceRooted|/system/xbin/su|/system/bin/su|com\.scottyab\.rootbeer|SuFile|Magisk)" "$SOURCE_DIR" 2>/dev/null \
    | { if [ -n "$APP_PACKAGE_PATH" ]; then grep -E "$APP_PACKAGE_SCOPE_REGEX"; else cat; fi; } | head -5 || true)
EMULATOR_DETECT=$(grep -rl --include="*.java" --include="*.kt" -iE "(isEmulator|goldfish|ranchu|Build\.FINGERPRINT.*generic|Build\.MODEL.*Emulator|ro\.hardware\.goldfish)" "$SOURCE_DIR" 2>/dev/null \
    | { if [ -n "$APP_PACKAGE_PATH" ]; then grep -E "$APP_PACKAGE_SCOPE_REGEX"; else cat; fi; } | head -5 || true)

if [ -n "$ROOT_DETECT" ]; then
    FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
    android_pt_calculate_risk "INFO" "LOCAL_ROOT" "HIGH"
    ROOT_FILES=$(echo "$ROOT_DETECT" | wc -l)
    echo -e "${CYAN}[INFO]${NC} Root detection present ($ROOT_FILES location(s)) - MASVS-RESILIENCE-1 [Risk: $RISK_SCORE $RISK_CLASS]"
    echo "$ROOT_DETECT" | while read -r l; do echo "  $l"; done || true
    echo "  Note: Assess bypass difficulty in Phase 2/3"
    echo ""
    if [ -n "$OUTPUT_DIR" ]; then
        ROOT_LOCATIONS=""
        while read -r l; do ROOT_LOCATIONS="$ROOT_LOCATIONS- $l"$'\n'; done <<< "$ROOT_DETECT"
        cat > "$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-root-detection-present.md" << ROOT_EOF
## Root Detection Present

**Type**: Finding
**MASVS Control**: MASVS-RESILIENCE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_ROOT
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Informational - assess bypass difficulty in Phase 2/3

### Description
Root detection mechanisms found in $ROOT_FILES location(s). Assess the implementation strength and bypass difficulty during dynamic analysis.

### Evidence
$ROOT_LOCATIONS
### Impact
To be determined after manual verification.

### Remediation
Ensure root detection uses multiple checks (file system, system properties, package manager) and is resistant to common bypass techniques (Magisk Hide, Frida hooks).
ROOT_EOF
    fi
else
    FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
    android_pt_calculate_risk "INFO" "LOCAL_ROOT" "HIGH"
    echo -e "${CYAN}[INFO]${NC} No root detection found - hardening observation - MASVS-RESILIENCE-1 [Risk: $RISK_SCORE $RISK_CLASS]"
    echo "  App does not appear to implement root detection"
    echo ""
    if [ -n "$OUTPUT_DIR" ]; then
        cat > "$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-no-root-detection.md" << ROOT_EOF
## No Root Detection

**Type**: Observation
**MASVS Control**: MASVS-RESILIENCE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_ROOT
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Observation

### Description
The application does not appear to implement root detection. On a rooted device, an attacker can inspect and modify application data, hook methods, and bypass other security controls.

### Impact
To be determined after manual verification.

### Remediation
Implement root detection using multiple techniques. Consider using libraries like RootBeer for comprehensive detection.
ROOT_EOF
    fi
fi

if [ -n "$EMULATOR_DETECT" ]; then
    FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
    android_pt_calculate_risk "INFO" "LOCAL_ROOT" "HIGH"
    echo -e "${CYAN}[INFO]${NC} Emulator detection present - MASVS-RESILIENCE-1 [Risk: $RISK_SCORE $RISK_CLASS]"
    echo "$EMULATOR_DETECT" | while read -r l; do echo "  $l"; done || true
    echo ""
    if [ -n "$OUTPUT_DIR" ]; then
        EMU_LOCATIONS=""
        while read -r l; do EMU_LOCATIONS="$EMU_LOCATIONS- $l"$'\n'; done <<< "$EMULATOR_DETECT"
        cat > "$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-emulator-detection-present.md" << EMU_EOF
## Emulator Detection Present

**Type**: Finding
**MASVS Control**: MASVS-RESILIENCE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_ROOT
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Informational - assess bypass difficulty in Phase 2/3

### Description
Emulator detection mechanisms found. Assess the implementation during dynamic analysis.

### Evidence
$EMU_LOCATIONS
### Impact
To be determined after manual verification.

### Remediation
Ensure emulator detection covers multiple indicators (Build properties, hardware characteristics, telephony values).
EMU_EOF
    fi
else
    FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
    android_pt_calculate_risk "INFO" "LOCAL_ROOT" "HIGH"
    echo -e "${CYAN}[INFO]${NC} No emulator detection found - hardening observation - MASVS-RESILIENCE-1 [Risk: $RISK_SCORE $RISK_CLASS]"
    echo ""
    if [ -n "$OUTPUT_DIR" ]; then
        cat > "$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-no-emulator-detection.md" << EMU_EOF
## No Emulator Detection

**Type**: Observation
**MASVS Control**: MASVS-RESILIENCE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_ROOT
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Observation

### Description
The application does not appear to implement emulator detection. This allows analysis in emulated environments without restriction.

### Impact
To be determined after manual verification.

### Remediation
Consider implementing emulator detection if the application handles sensitive data or transactions.
EMU_EOF
    fi
fi

echo "=== Code Quality ==="

# MASVS-CODE-3: the third-party dependency inventory. Gradle writes one version marker per
# dependency into the APK, so the list and the resolved versions are already in the decompiled
# output. The versions are reported as an inventory, never as screened: this project ships no
# advisory data and could not keep it current.
if command -v python3 >/dev/null 2>&1; then
    LIBRARY_TSV=$(mktemp)
    LIBRARY_ARGS=("$SOURCE_DIR")
    if [ -n "$OUTPUT_DIR" ]; then
        LIBRARY_ARGS+=(--json "$OUTPUT_DIR/library-inventory.json")
    fi
    if python3 "$SCRIPT_DIR/lib/library_inventory.py" "${LIBRARY_ARGS[@]}" > "$LIBRARY_TSV" 2>/dev/null; then
        while IFS=$'\t' read -r l_sev l_title l_masvs l_conf l_expl l_status l_desc l_evid l_remed; do
            [ -n "$l_title" ] || continue
            android_pt_report_finding "$l_sev" "$l_title" "$l_masvs" "$l_conf" "$l_expl" "$l_status" \
                "${l_desc//$'\x1f'/$'\n'}" "${l_evid//$'\x1f'/$'\n'}" "${l_remed//$'\x1f'/$'\n'}"
        done < "$LIBRARY_TSV"
    else
        echo -e "${YELLOW}[~]${NC} Library inventory failed; MASVS-CODE-3 is unassessed"
        echo ""
    fi
    rm -f "$LIBRARY_TSV"
else
    echo -e "${YELLOW}[~]${NC} python3 unavailable; MASVS-CODE-3 library inventory skipped"
    echo ""
fi

# MASVS-CODE-2: a mechanism for enforcing app updates. Absence is a hardening gap, not a
# vulnerability: an app with no forced-update path cannot retire a vulnerable version from
# the installed base, so every fix depends on the user choosing to update.
UPDATE_MECHANISM=$(grep -rn --include=*.java --include=*.kt --include=*.smali \
    -E 'AppUpdateManager|AppUpdateInfo|appUpdateInfo|startUpdateFlow|AppUpdateType|InAppUpdate|forceUpdate|minimumVersionCode|requiredVersion' \
    "$SOURCE_DIR" 2>/dev/null | head -10 || true)
if [ -n "$APP_PACKAGE_PATH" ] && [ -n "$UPDATE_MECHANISM" ]; then
    UPDATE_MECHANISM=$(printf '%s\n' "$UPDATE_MECHANISM" | grep -E "$APP_PACKAGE_SCOPE_REGEX" | head -10 || true)
fi
if [ -n "$UPDATE_MECHANISM" ]; then
    android_pt_report_finding "INFO" "App Update Mechanism Present" "MASVS-CODE-2" "MEDIUM" "REMOTE_INTERACTION" \
        "Observation - confirm the update is enforced, not merely offered" \
        "Indicators of an in-app or forced update mechanism were found. Verify whether the app can actually refuse to run an outdated version, or only shows an optional prompt the user can dismiss indefinitely. Only the former retires a vulnerable version from the installed base." \
        "$UPDATE_MECHANISM" \
        "Confirm the version check is server-authoritative and that the app blocks use below the minimum supported version."
else
    android_pt_report_finding "INFO" "No App Update Enforcement Mechanism" "MASVS-CODE-2" "MEDIUM" "REMOTE_INTERACTION" \
        "Observation - hardening gap, correlate with the app's release cadence" \
        "No in-app or forced update mechanism was found (no Play Core AppUpdateManager usage and no server-driven minimum-version check). The app cannot retire a vulnerable version from the installed base: once a flaw is fixed, users running the old build stay exposed until they choose to update. This is a hardening gap rather than a vulnerability on its own." \
        "No AppUpdateManager, in-app update flow or minimum-version check found under the scanned scope" \
        "Add a server-authoritative minimum supported version check, and use the Play In-App Updates API (AppUpdateManager with IMMEDIATE for security releases) to block outdated builds."
fi
echo ""

echo "=== UI Security ==="

# Check for FLAG_SECURE absence - only in app code
SENSITIVE_SEARCH_DIR="$SOURCE_DIR"
if [ -n "$APP_PACKAGE_PATH" ]; then
    APP_CODE_DIR=$(find "$SOURCE_DIR" -path "*/$APP_PACKAGE_PATH" -type d 2>/dev/null | head -1 || true)
    if [ -n "$APP_CODE_DIR" ]; then
        SENSITIVE_SEARCH_DIR="$APP_CODE_DIR"
    fi
fi

SENSITIVE_ACTIVITIES=$(grep -rl --include="*.java" --include="*.kt" -E "(password|login|payment|credit|bank|account|transfer|secret)" "$SENSITIVE_SEARCH_DIR" 2>/dev/null | head -10 || true)
if [ -n "$SENSITIVE_ACTIVITIES" ]; then
    FLAG_SECURE=$(grep -rl --include="*.java" --include="*.kt" "FLAG_SECURE" "$SENSITIVE_SEARCH_DIR" 2>/dev/null | head -1 || true)
    if [ -z "$FLAG_SECURE" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); LOW=$((LOW + 1))
        android_pt_calculate_risk "LOW" "LOCAL_PHYSICAL" "MEDIUM"
        echo -e "${YELLOW}[LOW]${NC} Missing FLAG_SECURE on sensitive screens - MASVS-PLATFORM-3 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "  Sensitive activities found but FLAG_SECURE is not set anywhere."
        echo "  Screenshots and screen recording can capture sensitive data."
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-missing-flag-secure.md"
            cat > "$FINDING_FILE" << FLAGSECURE_EOF
## Missing FLAG_SECURE on Sensitive Screens

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-3
**Severity**: LOW
**Confidence**: MEDIUM
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
Sensitive activities found but FLAG_SECURE is not set anywhere. Screenshots and screen recording can capture sensitive data displayed on these screens.

### Impact
To be determined after manual verification.

### Remediation
Add \`getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)\` to sensitive activities.
FLAGSECURE_EOF
        fi
    fi
fi

# Tapjacking protection check - vulnerability exists when filterTouchesWhenObscured is ABSENT
if [ -n "$SENSITIVE_ACTIVITIES" ]; then
    TAPJACK_PROTECT=$(grep -rl --include="*.java" --include="*.kt" --include="*.xml" "filterTouchesWhenObscured" "$SENSITIVE_SEARCH_DIR" 2>/dev/null | head -1 || true)
    if [ -z "$TAPJACK_PROTECT" ]; then
        FINDING_NUM=$((FINDING_NUM + 1)); LOW=$((LOW + 1))
        android_pt_calculate_risk "LOW" "LOCAL_PHYSICAL" "MEDIUM"
        echo -e "${YELLOW}[LOW]${NC} Missing Tapjacking Protection - MASVS-PLATFORM-3 [Risk: $RISK_SCORE $RISK_CLASS]"
        echo "  Sensitive activities found but filterTouchesWhenObscured is not set."
        echo "  Overlay attacks may trick users into performing unintended actions."
        echo ""
        if [ -n "$OUTPUT_DIR" ]; then
            FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-missing-tapjacking-protection.md"
            cat > "$FINDING_FILE" << TAPJACK_EOF
## Missing Tapjacking Protection

**Type**: Finding
**MASVS Control**: MASVS-PLATFORM-3
**Severity**: LOW
**Confidence**: MEDIUM
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
Sensitive activities do not use filterTouchesWhenObscured. Overlay attacks may trick users into performing unintended actions on sensitive screens.

### Impact
To be determined after manual verification.

### Remediation
Add \`android:filterTouchesWhenObscured="true"\` to sensitive UI elements or set it programmatically.
TAPJACK_EOF
        fi
    fi
fi

echo "=== Privacy ==="

scan_vuln "MEDIUM" "Device Fingerprinting" "MASVS-PRIVACY-2" \
    "ANDROID_ID|getDeviceId\s*\(|getMacAddress\s*\(|getImei\s*\(|AdvertisingIdClient|getAdvertisingId" \
    "Device identifiers are accessed for potential fingerprinting. ANDROID_ID, IMEI, MAC address, or Advertising ID collection may violate privacy regulations." \
    "$JAVA_KT" "" "true" "MEDIUM" "REMOTE_NO_INTERACTION"

# ============================================================
# SUMMARY
# ============================================================
echo "=============================="
echo "=== Scan Complete ==="
echo "=============================="
echo ""
echo "Scanner candidate summary (requires independent validation):"
echo -e "  ${RED}Critical: $CRITICAL${NC}"
echo -e "  ${RED}High:     $HIGH${NC}"
echo -e "  ${YELLOW}Medium:   $MEDIUM${NC}"
echo -e "  ${YELLOW}Low:      $LOW${NC}"
echo -e "  ${CYAN}Info:     $INFO${NC}"
echo "  Total:    $FINDING_NUM"
if [ -n "$APP_PACKAGE_PATH" ]; then
    echo -e "  ${GREEN}Filtered to app code: $APP_PACKAGE${NC}"
fi
echo ""

echo "  Overall risk: not assessed by pattern matching; validate candidates first."
echo ""

if [ -n "$OUTPUT_DIR" ]; then
    echo "Finding files written to: $OUTPUT_DIR/"
fi

echo ""
echo "Next steps:"
echo "  1. Manually verify each suspected finding"
echo "  2. Run find-secrets.sh for hardcoded credentials"
echo "  3. Run extract-endpoints.sh for API surface mapping"
echo "  4. Perform dynamic analysis with Frida for confirmed issues"
if [ -n "$OUTPUT_DIR" ]; then
    echo "  5. Generate report: bash android-pt/scripts/generate-report.sh $OUTPUT_DIR"
fi
