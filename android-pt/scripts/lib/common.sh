#!/usr/bin/env bash
# Shared helpers for Android PT shell entry points. Source only; do not execute.

android_pt_require_value() {
    local option="$1" value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value" >&2
        return 2
    fi
}

android_pt_json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}; value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}; value=${value//$'\r'/\\r}; value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

android_pt_make_temp_dir() {
    mktemp -d "${TMPDIR:-/tmp}/android-pt.XXXXXX"
}

android_pt_realpath() {
    realpath "$1" 2>/dev/null || printf '%s' "$1"
}

# Compare dotted version strings: succeeds when $1 >= $2. Missing components count
# as zero, so "17.6" >= "17.6.0".
#
# The loop counter must not be named `index`: that is an awk built-in function, and
# mawk, BusyBox awk and the BSD awk on macOS all reject it as a syntax error. An
# earlier copy of this helper used it, so every comparison failed on those awks and
# the dependency gate reported supported tool versions as unsupported.
android_pt_version_gte() {
    awk -v actual="$1" -v baseline="$2" 'BEGIN {
        actual_count = split(actual, actual_parts, ".")
        baseline_count = split(baseline, baseline_parts, ".")
        count = actual_count > baseline_count ? actual_count : baseline_count
        for (position = 1; position <= count; position++) {
            if (actual_parts[position] + 0 > baseline_parts[position] + 0) exit 0
            if (actual_parts[position] + 0 < baseline_parts[position] + 0) exit 1
        }
        exit 0
    }'
}

# Risk score for a scanner candidate: RISK = SEVERITY_BASE * EXPLOITABILITY * CONFIDENCE.
# Sets RISK_SCORE and RISK_CLASS in the caller. Three identical copies of this lived in
# vuln-scan.sh, find-secrets.sh and firebase-scan.sh; the score is comparable across
# scanners only while there is one implementation of it.
android_pt_calculate_risk() {
    local sev_label="$1" exploit_label="$2" conf_label="$3"
    local sev_val exploit_val conf_val
    case "$sev_label" in
        CRITICAL) sev_val=10 ;; HIGH) sev_val=8 ;; MEDIUM) sev_val=5 ;;
        LOW) sev_val=2 ;; INFO|*) sev_val=0.5 ;;
    esac
    case "$exploit_label" in
        REMOTE_NO_INTERACTION) exploit_val=1.0 ;; REMOTE_INTERACTION) exploit_val=0.8 ;;
        LOCAL_PHYSICAL) exploit_val=0.5 ;; LOCAL_ROOT) exploit_val=0.3 ;; *) exploit_val=0.5 ;;
    esac
    case "$conf_label" in
        CONFIRMED) conf_val=1.0 ;; HIGH) conf_val=0.9 ;; MEDIUM) conf_val=0.7 ;;
        LOW) conf_val=0.4 ;; *) conf_val=0.4 ;;
    esac
    RISK_SCORE=$(awk "BEGIN {printf \"%.1f\", $sev_val * $exploit_val * $conf_val}")
    if awk "BEGIN {exit !($RISK_SCORE >= 9.0)}"; then RISK_CLASS="CRITICAL"
    elif awk "BEGIN {exit !($RISK_SCORE >= 7.0)}"; then RISK_CLASS="HIGH"
    elif awk "BEGIN {exit !($RISK_SCORE >= 4.0)}"; then RISK_CLASS="MEDIUM"
    elif awk "BEGIN {exit !($RISK_SCORE >= 1.0)}"; then RISK_CLASS="LOW"
    else RISK_CLASS="INFO"; fi
}

# Write a finding whose evidence is already computed, for a structured analyser that parses
# a format rather than matching patterns. Keeps those findings in the same Markdown shape
# that normalize-findings.sh consumes.
#
# Args: severity title masvs confidence exploitability status description evidence remediation
# Requires in the caller: FINDING_NUM, the CRITICAL/HIGH/MEDIUM/LOW/INFO counters, the
# RED/YELLOW/CYAN/NC colour variables, and OUTPUT_DIR (empty to print without writing).
android_pt_report_finding() {
    local severity="$1" title="$2" masvs="$3" confidence="$4" exploitability="$5"
    local status_text="$6" description="$7" evidence="$8" remediation="$9"
    local COLOR

    FINDING_NUM=$((FINDING_NUM + 1))
    case "$severity" in
        CRITICAL) CRITICAL=$((CRITICAL + 1)); COLOR="$RED" ;;
        HIGH) HIGH=$((HIGH + 1)); COLOR="$RED" ;;
        MEDIUM) MEDIUM=$((MEDIUM + 1)); COLOR="$YELLOW" ;;
        LOW) LOW=$((LOW + 1)); COLOR="$YELLOW" ;;
        INFO) INFO=$((INFO + 1)); COLOR="$CYAN" ;;
        *) COLOR="$NC" ;;
    esac

    android_pt_calculate_risk "$severity" "$exploitability" "$confidence"
    echo -e "${COLOR}[$severity]${NC} $title - $masvs [Risk: $RISK_SCORE $RISK_CLASS]"
    printf '%s\n' "$evidence" | head -10 | while IFS= read -r line; do
        [ -n "$line" ] && echo "  $line"
    done || true
    echo ""

    if [ -n "$OUTPUT_DIR" ]; then
        local slug
        slug=$(echo "$title" | tr ' ' '-' | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-')
        cat > "$OUTPUT_DIR/$(printf '%03d' "$FINDING_NUM")-$slug.md" << REPORT_EOF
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
$evidence
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
$remediation
REPORT_EOF
    fi
}

# Strip the JVM launcher notices that precede a Java tool's own output.
#
# The JVM writes "Picked up JAVA_TOOL_OPTIONS: ..." to stderr before the program runs, so
# `tool --version 2>&1 | head -1` reads the notice instead of the version. That alone would
# only lose the version; what makes it dangerous is that the notice commonly carries a proxy
# address, so a version regex then extracts "127.0.0" out of "127.0.0.1" and a
# minimum-version gate passes on a number no tool ever reported. Observed with
# JAVA_TOOL_OPTIONS set: jadx 1.5.3 and apktool 2.12.0 both reported as "127.0.0".
android_pt_strip_jvm_notices() {
    grep -avE '^(Picked up (JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS):|OpenJDK [0-9]+-Bit Server VM warning:)' || true
}

# First dotted version in a tool's output, with JVM notices removed. Prints nothing when the
# output holds no version-shaped token, so the caller can tell "older than the minimum" from
# "never read" and refuse to claim the gate passed.
android_pt_tool_version() {
    "$@" 2>&1 | android_pt_strip_jvm_notices | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 || true
}
