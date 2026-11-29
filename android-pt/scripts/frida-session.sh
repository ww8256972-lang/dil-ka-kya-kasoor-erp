#!/usr/bin/env bash
# frida-session.sh - Run an authorized Frida session and capture dynamic evidence
# Usage: frida-session.sh --confirm-active-testing --package com.example.app [--spawn|--attach] [--script hook.js] [--log-dir DIR] [--device DEVICE_ID]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

CONFIRM=false
PACKAGE=""
MODE="spawn"
SCRIPT_FILE=""
LOG_DIR=""
DEVICE_ID=""
ADB_BIN=""
FRIDA_BIN="frida"
FRIDA_HOST=""
FRIDA_TARGET=""
FRIDA_EXTRA_ARGS=()
FRIDA_EXTRA_COUNT=0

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
        --confirm-active-testing)
            CONFIRM=true
            shift
            ;;
        --package|-p)
            require_arg_value "$1" "${2:-}"
            PACKAGE="$2"
            shift 2
            ;;
        --spawn)
            MODE="spawn"
            shift
            ;;
        --attach)
            MODE="attach"
            shift
            ;;
        --script|-s)
            require_arg_value "$1" "${2:-}"
            SCRIPT_FILE="$2"
            shift 2
            ;;
        --log-dir|-o)
            require_arg_value "$1" "${2:-}"
            LOG_DIR="$2"
            shift 2
            ;;
        --device|-d)
            require_arg_value "$1" "${2:-}"
            DEVICE_ID="$2"
            shift 2
            ;;
        --adb-bin)
            require_arg_value "$1" "${2:-}"
            ADB_BIN="$2"
            shift 2
            ;;
        --frida-bin)
            require_arg_value "$1" "${2:-}"
            FRIDA_BIN="$2"
            shift 2
            ;;
        --frida-host)
            require_arg_value "$1" "${2:-}"
            FRIDA_HOST="$2"
            shift 2
            ;;
        --frida-target)
            require_arg_value "$1" "${2:-}"
            FRIDA_TARGET="$2"
            shift 2
            ;;
        --frida-arg)
            require_arg_value "$1" "${2:-}"
            FRIDA_EXTRA_ARGS+=("$2")
            FRIDA_EXTRA_COUNT=$((FRIDA_EXTRA_COUNT + 1))
            shift 2
            ;;
        --help|-h)
            echo "Usage: frida-session.sh --confirm-active-testing --package pkg [--spawn|--attach] [--script hook.js] [--log-dir DIR] [--device DEVICE_ID]"
            echo "       [--adb-bin adb.exe] [--frida-bin /path/to/frida] [--frida-host HOST:PORT] [--frida-target Gadget]"
            echo ""
            echo "Runs Frida only after explicit authorization confirmation and captures session evidence."
            echo "This runner does not generate Frida scripts."
            exit 0
            ;;
        *)
            echo "Unknown argument: $1"
            exit 1
            ;;
    esac
done

if ! $CONFIRM; then
    echo "Error: dynamic testing requires --confirm-active-testing"
    echo "Only use this script for authorized assessments."
    exit 1
fi

if [ -z "$PACKAGE" ]; then
    echo "Error: --package is required"
    exit 1
fi

if [ -n "$SCRIPT_FILE" ] && [ ! -f "$SCRIPT_FILE" ]; then
    echo "Error: Frida script not found: $SCRIPT_FILE"
    exit 1
fi
SCRIPT_SHA256=""
if [ -n "$SCRIPT_FILE" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
        SCRIPT_SHA256=$(sha256sum "$SCRIPT_FILE" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        SCRIPT_SHA256=$(shasum -a 256 "$SCRIPT_FILE" | awk '{print $1}')
    fi
fi

if ! command -v "$FRIDA_BIN" >/dev/null 2>&1; then
    echo "Error: frida CLI not found. Install a frida-tools release compatible with Frida core 17.6+."
    exit 1
fi
if [ -n "$FRIDA_TARGET" ] && [ "$MODE" = "spawn" ]; then
    echo "Error: --frida-target is only supported with --attach"
    exit 1
fi
if [ -n "$FRIDA_HOST" ] && ! [[ "$FRIDA_HOST" =~ ^[^[:space:]:]+:[0-9]+$ ]]; then
    echo "Error: --frida-host requires HOST:PORT"
    exit 1
fi

extract_version() {
    echo "$1" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1
}

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

adb_device_count() {
    "$1" devices 2>/dev/null | tr -d '\r' | awk 'NR>1 && $2=="device" {count++} END {print count+0}'
}

if [ -z "$ADB_BIN" ]; then
    if command -v adb >/dev/null 2>&1 && [ "$(adb_device_count adb)" -gt 0 ]; then
        ADB_BIN="adb"
    elif grep -qi microsoft /proc/version 2>/dev/null && command -v adb.exe >/dev/null 2>&1 &&
         [ "$(adb_device_count adb.exe)" -gt 0 ]; then
        ADB_BIN="adb.exe"
    elif command -v adb >/dev/null 2>&1; then
        ADB_BIN="adb"
    fi
fi
if [ -z "$ADB_BIN" ] || ! command -v "$ADB_BIN" >/dev/null 2>&1; then
    echo "Error: adb not found; pass --adb-bin when Windows ADB is outside PATH"
    exit 1
fi

ADB=("$ADB_BIN")
if [ -n "$DEVICE_ID" ]; then ADB+=(-s "$DEVICE_ID"); fi
if [ -n "$FRIDA_HOST" ]; then
    FRIDA_DEVICE_ARGS=(-H "$FRIDA_HOST")
elif [ -n "$DEVICE_ID" ]; then
    FRIDA_DEVICE_ARGS=(-D "$DEVICE_ID")
else
    FRIDA_DEVICE_ARGS=(-U)
fi
FRIDA_TARGET="${FRIDA_TARGET:-$PACKAGE}"

if [ -z "$LOG_DIR" ]; then
    LOG_DIR="./dynamic-evidence/${PACKAGE}-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$LOG_DIR/artifacts"

FRIDA_VERSION_RAW=$("$FRIDA_BIN" --version 2>/dev/null || true)
FRIDA_VERSION=$(extract_version "$FRIDA_VERSION_RAW")
if [ -n "$FRIDA_VERSION" ] && ! android_pt_version_gte "$FRIDA_VERSION" "17.6"; then
    echo "[!] Frida $FRIDA_VERSION detected; Android 15/16 workflows require Frida 17.6+"
fi

DEVICE_LIST=$("${ADB[@]}" devices 2>/dev/null | tr -d '\r' | sed '1d' | awk 'NF {print $0}' || true)
if [ -z "$DEVICE_LIST" ]; then
    echo "Error: no adb device available"
    exit 1
fi

if ! "${ADB[@]}" shell pm path "$PACKAGE" >/dev/null 2>&1; then
    echo "Error: package not installed or inaccessible: $PACKAGE"
    exit 1
fi

# shellcheck disable=SC2016 # command substitutions intentionally execute on the device shell
DEVICE_PROPS=$("${ADB[@]}" shell 'printf "model=%s\nmanufacturer=%s\nandroid=%s\nabi=%s\n" "$(getprop ro.product.model)" "$(getprop ro.product.manufacturer)" "$(getprop ro.build.version.release)" "$(getprop ro.product.cpu.abi)"' 2>/dev/null | tr -d '\r' || true)
APP_INFO=$("${ADB[@]}" shell dumpsys package "$PACKAGE" 2>/dev/null | grep -E 'versionName=|versionCode=|firstInstallTime=|lastUpdateTime=|pkgFlags=|targetSdk=' | head -20 | tr -d '\r' || true)
FRIDA_SERVER_VERSION=""
if [ -z "$FRIDA_HOST" ]; then
    FRIDA_SERVER_VERSION=$("${ADB[@]}" shell '/data/local/tmp/frida-server --version' 2>/dev/null | tr -d '\r' || true)
fi

cat > "$LOG_DIR/device.json" << EOF
{
  "adb_device": "$(json_escape "$DEVICE_ID")",
  "adb_binary": "$(json_escape "$ADB_BIN")",
  "adb_devices": "$(json_escape "$DEVICE_LIST")",
  "properties": "$(json_escape "$DEVICE_PROPS")",
  "frida_client_version": "$(json_escape "$FRIDA_VERSION_RAW")",
  "frida_server_version": "$(json_escape "$FRIDA_SERVER_VERSION")"
}
EOF

cat > "$LOG_DIR/app.json" << EOF
{
  "package": "$(json_escape "$PACKAGE")",
  "package_info": "$(json_escape "$APP_INFO")"
}
EOF

cat > "$LOG_DIR/traffic-notes.md" << EOF
# Traffic Notes

- Proxy:
- CA installed:
- Pinning status:
- Notable requests:
- Evidence files:
EOF

cat > "$LOG_DIR/analyst-notes.md" << EOF
# Analyst Notes

- Objective:
- Authorization:
- Script:
- Observations:
- Follow-up:
EOF

FRIDA_CMD=("$FRIDA_BIN" "${FRIDA_DEVICE_ARGS[@]}")
if [ "$MODE" = "spawn" ]; then
    FRIDA_CMD+=(-f "$PACKAGE")
else
    FRIDA_CMD+=(-n "$FRIDA_TARGET")
fi
if [ -n "$SCRIPT_FILE" ]; then
    FRIDA_CMD+=(-l "$SCRIPT_FILE")
fi
# Bash 3.2 (the macOS system Bash) errors on an empty array under `set -u`.
if [ "$FRIDA_EXTRA_COUNT" -gt 0 ]; then
    FRIDA_CMD+=("${FRIDA_EXTRA_ARGS[@]}")
fi

printf '%q ' "${FRIDA_CMD[@]}" > "$LOG_DIR/frida-command.txt"
printf '\n' >> "$LOG_DIR/frida-command.txt"

cat > "$LOG_DIR/session.json" << EOF
{
  "generated": "$(date '+%Y-%m-%d %H:%M:%S')",
  "package": "$(json_escape "$PACKAGE")",
  "mode": "$(json_escape "$MODE")",
  "frida_host": "$(json_escape "$FRIDA_HOST")",
  "frida_target": "$(json_escape "$FRIDA_TARGET")",
  "script": "$(json_escape "$SCRIPT_FILE")",
  "script_sha256": "$(json_escape "$SCRIPT_SHA256")",
  "log_dir": "$(json_escape "$LOG_DIR")",
  "command_file": "frida-command.txt",
  "confirmed_active_testing": true
}
EOF

echo "=== Android PT - Frida Session ==="
echo "Package: $PACKAGE"
echo "Mode: $MODE"
echo "Evidence: $LOG_DIR"
echo "Frida client: ${FRIDA_VERSION_RAW:-unknown}"
if [ -n "$FRIDA_HOST" ]; then
    echo "Frida remote host: $FRIDA_HOST (target: $FRIDA_TARGET)"
elif [ -n "$FRIDA_SERVER_VERSION" ]; then
    echo "Frida server: $FRIDA_SERVER_VERSION"
else
    echo "[!] frida-server version not readable at /data/local/tmp/frida-server"
fi
echo ""
echo "[*] Starting logcat capture..."
# Do not erase the device's shared log buffer; capture from the current tail.
"${ADB[@]}" logcat -v threadtime -T 1 > "$LOG_DIR/logcat.txt" 2>&1 &
LOGCAT_PID=$!

# shellcheck disable=SC2317,SC2329 # invoked indirectly by EXIT trap
cleanup() {
    if [ -n "${LOGCAT_PID:-}" ]; then
        kill "$LOGCAT_PID" >/dev/null 2>&1 || true
        wait "$LOGCAT_PID" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

echo "[*] Running Frida. Press Ctrl+C to end the session."
set +e
"${FRIDA_CMD[@]}" 2>&1 | tee "$LOG_DIR/frida.log"
FRIDA_STATUS=${PIPESTATUS[0]}
set -e

echo "$FRIDA_STATUS" > "$LOG_DIR/frida-exit-code.txt"
python3 "$SCRIPT_DIR/lib/frida_events.py" "$LOG_DIR/frida.log" --output "$LOG_DIR/hook-events.json" || true
echo ""
echo "Session complete. Evidence saved to: $LOG_DIR"
exit "$FRIDA_STATUS"
