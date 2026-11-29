#!/usr/bin/env bash
# check-deps.sh - Verify and optionally install tools for Android PT
# Usage: check-deps.sh [--install]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

AUTO_INSTALL=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --install) AUTO_INSTALL=true; shift ;;
        --dry-run) AUTO_INSTALL=false; shift ;;
        --help|-h) echo "Usage: check-deps.sh [--install|--dry-run]"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

# Detect platform
IS_WSL=false
IS_MAC=false
PKG_MANAGER=""

if grep -qi microsoft /proc/version 2>/dev/null; then
    IS_WSL=true
elif [[ "$(uname)" == "Darwin" ]]; then
    IS_MAC=true
fi

# Detect package manager
if command -v apt-get &>/dev/null; then
    PKG_MANAGER="apt"
elif command -v brew &>/dev/null; then
    PKG_MANAGER="brew"
elif command -v dnf &>/dev/null; then
    PKG_MANAGER="dnf"
elif command -v pacman &>/dev/null; then
    PKG_MANAGER="pacman"
fi

# Extract version number from string
extract_version() {
    echo "$1" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1
}

echo "=== Android PT Skill - Dependency Check ==="
if $IS_WSL; then
    echo -e "Platform: ${CYAN}WSL (Windows Subsystem for Linux)${NC}"
elif $IS_MAC; then
    echo -e "Platform: ${CYAN}macOS${NC}"
else
    echo -e "Platform: ${CYAN}Linux${NC}"
fi
echo "Package manager: ${PKG_MANAGER:-none detected}"
if $AUTO_INSTALL; then
    echo -e "Mode: ${CYAN}Auto-install enabled${NC}"
fi
echo ""

MISSING_REQUIRED=0
MISSING_OPTIONAL=0

install_tool() {
    local tool="$1"
    local display="$2"
    shift 2

    if $AUTO_INSTALL; then
        echo -e "  ${CYAN}[>]${NC} Installing $tool..."
        if "$@" 2>&1 | tail -3; then
            echo -e "  ${GREEN}[+]${NC} $tool installed successfully"
            return 0
        else
            echo -e "  ${RED}[-]${NC} Failed to install $tool"
            return 1
        fi
    else
        echo -e "      Install: $display"
        return 0
    fi
}

check_and_install() {
    local tool="$1"
    local required="$2"  # "required" or "optional"

    if command -v "$tool" &>/dev/null; then
        # `--version` is not universal: apktool's own spelling is `apktool version`, and with
        # --version it prints an "Unrecognized command" usage block that used to be displayed
        # here as if it were the version. JVM notices are stripped for the same reason.
        local version_args
        case "$tool" in
            apktool) version_args="version" ;;
            *) version_args="--version" ;;
        esac
        VERSION=$("$tool" $version_args 2>&1 | android_pt_strip_jvm_notices | head -1 || true)
        [ -n "$VERSION" ] || VERSION="version unknown"
        echo -e "  ${GREEN}[OK]${NC} $tool - $VERSION"
        return 0
    fi

    if [[ "$required" == "required" ]]; then
        echo -e "  ${RED}[MISSING]${NC} $tool"
        MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
    else
        echo -e "  ${YELLOW}[MISSING]${NC} $tool (optional)"
        MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    fi

    # Provide install commands
    case "$tool" in
        java)
            case "$PKG_MANAGER" in
                apt) install_tool "$tool" "sudo apt-get install -y openjdk-17-jdk" sudo apt-get install -y openjdk-17-jdk ;;
                brew) install_tool "$tool" "brew install openjdk@17" brew install openjdk@17 ;;
                dnf) install_tool "$tool" "sudo dnf install -y java-17-openjdk-devel" sudo dnf install -y java-17-openjdk-devel ;;
                pacman) install_tool "$tool" "sudo pacman -S --noconfirm jdk17-openjdk" sudo pacman -S --noconfirm jdk17-openjdk ;;
                *) echo "      Install JDK 17+ from https://adoptium.net/" ;;
            esac
            ;;
        jadx)
            case "$PKG_MANAGER" in
                brew) install_tool "$tool" "brew install jadx" brew install jadx ;;
                *)
                    echo "      Install from https://github.com/skylot/jadx/releases"
                    echo "      Quick install:"
                    echo "        wget https://github.com/skylot/jadx/releases/latest/download/jadx-nightly.zip"
                    echo "        unzip jadx-nightly.zip -d \$HOME/jadx && export PATH=\$HOME/jadx/bin:\$PATH"
                    if $AUTO_INSTALL; then
                        echo -e "  ${CYAN}[>]${NC} Installing jadx..."
                        mkdir -p "$HOME/tools"
                        # Use sed to parse JSON (avoids grep -P dependency)
                        JADX_URL=$(curl -fsSL https://api.github.com/repos/skylot/jadx/releases/latest | sed -n 's/.*"browser_download_url":\s*"\([^"]*jadx-[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.zip\)".*/\1/p' | head -1) || JADX_URL=""
                        if [ -n "$JADX_URL" ]; then
                            JADX_ARCHIVE=$(mktemp -t jadx.XXXXXX.zip)
                            if ! curl -fL --proto '=https' --tlsv1.2 "$JADX_URL" -o "$JADX_ARCHIVE" || ! unzip -tq "$JADX_ARCHIVE" >/dev/null; then
                                echo -e "  ${RED}[-]${NC} jadx download failed archive validation"
                                rm -f "$JADX_ARCHIVE"
                                return 1
                            fi
                            if [ -z "${JADX_SHA256:-}" ]; then
                                echo -e "  ${RED}[-]${NC} JADX_SHA256 is required for verified auto-install"
                                echo "      Set it to the SHA-256 published for the selected jadx release."
                                rm -f "$JADX_ARCHIVE"
                                return 1
                            fi
                            printf '%s  %s\n' "$JADX_SHA256" "$JADX_ARCHIVE" | sha256sum -c - >/dev/null || {
                                echo -e "  ${RED}[-]${NC} jadx checksum verification failed"; rm -f "$JADX_ARCHIVE"; return 1;
                            }
                            unzip -qo "$JADX_ARCHIVE" -d "$HOME/tools/jadx"
                            chmod +x "$HOME/tools/jadx/bin/jadx" 2>/dev/null || true
                            rm -f "$JADX_ARCHIVE"
                            # Avoid duplicate PATH entries
                            if ! grep -q 'tools/jadx/bin' "$HOME/.bashrc" 2>/dev/null; then
                                echo "export PATH=\"\$HOME/tools/jadx/bin:\$PATH\"" >> "$HOME/.bashrc"
                            fi
                            export PATH="$HOME/tools/jadx/bin:$PATH"
                            echo -e "  ${GREEN}[+]${NC} jadx installed to ~/tools/jadx (added to PATH in .bashrc)"
                        else
                            echo -e "  ${RED}[-]${NC} Could not determine jadx download URL"
                        fi
                    fi
                    ;;
            esac
            ;;
        apktool)
            case "$PKG_MANAGER" in
                brew) install_tool "$tool" "brew install apktool" brew install apktool ;;
                *)
                    echo "      Install from https://apktool.org/docs/install"
                    if $AUTO_INSTALL; then
                        echo -e "  ${CYAN}[>]${NC} Installing apktool..."
                        mkdir -p "$HOME/tools/bin"
                        # Download apktool jar from official iBotPeaches repository
                        APKTOOL_URL=$(curl -fsSL https://api.github.com/repos/iBotPeaches/Apktool/releases/latest 2>/dev/null | sed -n 's/.*"browser_download_url":\s*"\([^"]*apktool_[0-9][^"]*\.jar\)".*/\1/p' | head -1) || APKTOOL_URL=""
                        if [ -n "$APKTOOL_URL" ]; then
                            APKTOOL_JAR=$(mktemp -t apktool.XXXXXX.jar)
                            APKTOOL_WRAPPER=$(mktemp -t apktool-wrapper.XXXXXX)
                            if ! curl -fL --proto '=https' --tlsv1.2 "$APKTOOL_URL" -o "$APKTOOL_JAR" \
                                || ! jar tf "$APKTOOL_JAR" >/dev/null \
                                || ! curl -fL --proto '=https' --tlsv1.2 "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool" -o "$APKTOOL_WRAPPER"; then
                                echo -e "  ${RED}[-]${NC} apktool download failed validation"
                                rm -f "$APKTOOL_JAR" "$APKTOOL_WRAPPER"
                                return 1
                            fi
                            if [ -z "${APKTOOL_SHA256:-}" ]; then
                                echo -e "  ${RED}[-]${NC} APKTOOL_SHA256 is required for verified auto-install"
                                echo "      Set it to the SHA-256 published for the selected apktool release."
                                rm -f "$APKTOOL_JAR" "$APKTOOL_WRAPPER"
                                return 1
                            fi
                            printf '%s  %s\n' "$APKTOOL_SHA256" "$APKTOOL_JAR" | sha256sum -c - >/dev/null || {
                                echo -e "  ${RED}[-]${NC} apktool checksum verification failed"; rm -f "$APKTOOL_JAR" "$APKTOOL_WRAPPER"; return 1;
                            }
                            mv "$APKTOOL_JAR" "$HOME/tools/bin/apktool.jar"
                            # Download wrapper script from official source
                            mv "$APKTOOL_WRAPPER" "$HOME/tools/bin/apktool"
                            chmod +x "$HOME/tools/bin/apktool"
                            # Avoid duplicate PATH entries
                            if ! grep -q 'tools/bin' "$HOME/.bashrc" 2>/dev/null; then
                                echo "export PATH=\"\$HOME/tools/bin:\$PATH\"" >> "$HOME/.bashrc"
                            fi
                            export PATH="$HOME/tools/bin:$PATH"
                            echo -e "  ${GREEN}[+]${NC} apktool installed to ~/tools/bin/"
                        else
                            echo -e "  ${RED}[-]${NC} Could not determine apktool download URL"
                            echo "      Install manually from https://apktool.org/docs/install"
                        fi
                    fi
                    ;;
            esac
            ;;
        adb)
            case "$PKG_MANAGER" in
                apt) install_tool "$tool" "sudo apt-get install -y android-tools-adb" sudo apt-get install -y android-tools-adb ;;
                brew) install_tool "$tool" "brew install android-platform-tools" brew install android-platform-tools ;;
                dnf) install_tool "$tool" "sudo dnf install -y android-tools" sudo dnf install -y android-tools ;;
                pacman) install_tool "$tool" "sudo pacman -S --noconfirm android-tools" sudo pacman -S --noconfirm android-tools ;;
                *) echo "      Install from https://developer.android.com/tools/releases/platform-tools" ;;
            esac
            ;;
        curl)
            case "$PKG_MANAGER" in
                apt) install_tool "$tool" "sudo apt-get install -y curl" sudo apt-get install -y curl ;;
                brew) install_tool "$tool" "brew install curl" brew install curl ;;
                dnf) install_tool "$tool" "sudo dnf install -y curl" sudo dnf install -y curl ;;
                pacman) install_tool "$tool" "sudo pacman -S --noconfirm curl" sudo pacman -S --noconfirm curl ;;
                *) echo "      Install curl from https://curl.se/" ;;
            esac
            ;;
        frida)
            install_tool "$tool" "python3 -m pip install --user frida-tools" python3 -m pip install --user frida-tools
            ;;
        objection)
            install_tool "$tool" "python3 -m pip install --user objection" python3 -m pip install --user objection
            ;;
        mitmproxy|mitmdump)
            case "$PKG_MANAGER" in
                brew) install_tool "$tool" "brew install mitmproxy" brew install mitmproxy ;;
                *) install_tool "$tool" "python3 -m pip install --user mitmproxy" python3 -m pip install --user mitmproxy ;;
            esac
            ;;
        strings)
            case "$PKG_MANAGER" in
                apt) install_tool "$tool" "sudo apt-get install -y binutils" sudo apt-get install -y binutils ;;
                *) echo "      Usually included with binutils" ;;
            esac
            ;;
        *)
            echo "      No auto-install available for $tool"
            ;;
    esac
}

echo "--- Shell ---"
# The scripts are the deliverable, so the shell running them is a dependency like
# any other. Bash 4.0+ is what the pattern is exercised against in CI; the entry
# points avoid the empty-array expansion that aborts under `set -u` on 3.2, but an
# older shell is still reported so a surprise is never silent.
BASH_RUNTIME_VERSION="${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}"
if android_pt_version_gte "$BASH_RUNTIME_VERSION" "4.0"; then
    echo -e "  ${GREEN}[OK]${NC} bash - $BASH_RUNTIME_VERSION"
else
    echo -e "  ${YELLOW}[OLD]${NC} bash - $BASH_RUNTIME_VERSION (4.0+ recommended)"
    echo "      macOS ships Bash 3.2. Install a current Bash with 'brew install bash'"
    echo "      and run the scripts with it if you hit shell errors."
    MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
fi

echo ""
echo "--- Required Tools ---"
for tool in java jadx apktool adb curl; do
    check_and_install "$tool" "required"
done

echo ""
echo "--- Python & Build Tools ---"
# Python 3.10+ is required by the normalized finding, coverage, triage, report,
# and benchmark pipelines (modern type syntax is used by these entry points).
if command -v python3 &>/dev/null; then
    PY_VERSION=$(python3 --version 2>&1 || echo "unknown")
    PY_VERSION_NUMBER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || echo "0")
    if android_pt_version_gte "$PY_VERSION_NUMBER" "3.10"; then
        echo -e "  ${GREEN}[OK]${NC} python3 - $PY_VERSION"
    else
        echo -e "  ${RED}[UNSUPPORTED]${NC} python3 - $PY_VERSION (3.10+ required)"
        MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
    fi
else
    echo -e "  ${RED}[MISSING]${NC} python3 (3.10+ required for reports and finding normalization)"
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
    case "$PKG_MANAGER" in
        apt) install_tool "python3" "sudo apt-get install -y python3" sudo apt-get install -y python3 ;;
        brew) install_tool "python3" "brew install python3" brew install python3 ;;
        dnf) install_tool "python3" "sudo dnf install -y python3" sudo dnf install -y python3 ;;
        pacman) install_tool "python3" "sudo pacman -S --noconfirm python" sudo pacman -S --noconfirm python ;;
        *) echo "      Install Python 3 from https://www.python.org/" ;;
    esac
fi

# pip3
if command -v pip3 &>/dev/null; then
    PIP_VERSION=$(pip3 --version 2>&1 | head -1 || echo "unknown")
    echo -e "  ${GREEN}[OK]${NC} pip3 - $PIP_VERSION"
else
    echo -e "  ${YELLOW}[MISSING]${NC} pip3 (optional, needed for frida/objection install)"
    MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    case "$PKG_MANAGER" in
        apt) install_tool "pip3" "sudo apt-get install -y python3-pip" sudo apt-get install -y python3-pip ;;
        *) echo "      Install via: python3 -m ensurepip or package manager" ;;
    esac
fi

echo ""
echo "--- HTTP Tools (for Firebase scanner) ---"
if command -v jq &>/dev/null; then
    VERSION=$(jq --version 2>&1 || echo "unknown")
    echo -e "  ${GREEN}[OK]${NC} jq - $VERSION"
else
    echo -e "  ${YELLOW}[MISSING]${NC} jq (optional, improves Firebase scan output)"
    MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    case "$PKG_MANAGER" in
        apt) install_tool "jq" "sudo apt-get install -y jq" sudo apt-get install -y jq ;;
        brew) install_tool "jq" "brew install jq" brew install jq ;;
        dnf) install_tool "jq" "sudo dnf install -y jq" sudo dnf install -y jq ;;
        pacman) install_tool "jq" "sudo pacman -S --noconfirm jq" sudo pacman -S --noconfirm jq ;;
        *) echo "      Install jq from https://stedolan.github.io/jq/" ;;
    esac
fi

echo ""
echo "--- Version Checks ---"
# Check minimum versions for installed tools
if command -v java &>/dev/null; then
    # The version sits in quotes on java's first real output line, after any JVM notice.
    JAVA_VER_RAW=$(java -version 2>&1 | android_pt_strip_jvm_notices | grep -oE '"[^"]*"' | head -1 | tr -d '"' || true)
    # Legacy format "1.8.0_201" -> 8; modern format "17.0.1" -> 17.
    JAVA_VER=$(printf '%s' "$JAVA_VER_RAW" | grep -oE '^[0-9]+' || true)
    if [ "$JAVA_VER" = "1" ]; then
        JAVA_VER=$(printf '%s' "$JAVA_VER_RAW" | grep -oE '^1\.[0-9]+' | cut -d. -f2 || true)
    fi
    if [ -z "$JAVA_VER" ]; then
        echo -e "  ${YELLOW}[?]${NC} java is installed but its version could not be read; the 17+ requirement is unverified"
        MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    elif [ "$JAVA_VER" -lt 17 ] 2>/dev/null; then
        echo -e "  ${YELLOW}[!]${NC} Java $JAVA_VER_RAW (major: $JAVA_VER) < 17 (recommended minimum)"
    else
        echo -e "  ${GREEN}[OK]${NC} Java version $JAVA_VER_RAW (major: $JAVA_VER) >= 17"
    fi
fi

# Compare one installed tool against a minimum version. An unreadable version is reported as
# unverified rather than printed as a pass: claiming a gate was met on a version nothing
# reported is worse than saying it could not be checked.
check_tool_minimum() {
    local label="$1" minimum="$2"
    shift 2
    local found
    found=$(android_pt_tool_version "$@")
    if [ -z "$found" ]; then
        echo -e "  ${YELLOW}[?]${NC} $label is installed but its version could not be read ('$*'); the $minimum+ requirement is unverified"
        MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    elif ! android_pt_version_gte "$found" "$minimum"; then
        echo -e "  ${YELLOW}[!]${NC} $label $found < $minimum (recommended minimum)"
    else
        echo -e "  ${GREEN}[OK]${NC} $label version $found >= $minimum"
    fi
}

command -v jadx &>/dev/null && check_tool_minimum "jadx" "1.5.0" jadx --version
# apktool has no --version: it is `apktool v|version`, and --version prints the usage block,
# whose first version-shaped token is smali's rather than apktool's.
command -v apktool &>/dev/null && check_tool_minimum "apktool" "2.9.0" apktool version
command -v frida &>/dev/null && check_tool_minimum "frida" "17.0.0" frida --version

echo ""
echo "--- Optional Tools (recommended) ---"
for tool in frida objection mitmproxy mitmdump strings; do
    check_and_install "$tool" "optional"
done

if command -v frida &>/dev/null; then
    FRIDA_CLIENT_VERSION=$(extract_version "$(frida --version 2>/dev/null || true)")
    if [ -n "$FRIDA_CLIENT_VERSION" ]; then
        if android_pt_version_gte "$FRIDA_CLIENT_VERSION" "17.6"; then
            echo -e "  ${GREEN}[OK]${NC} Frida meets Android 15/16 recommendation (>= 17.6)"
        else
            echo -e "  ${YELLOW}[!]${NC} Frida $FRIDA_CLIENT_VERSION detected; Android 15/16 workflows require Frida 17.6+"
            echo "      Upgrade: pipx upgrade frida-tools or pip install -U frida-tools"
        fi
    fi
fi

echo ""
echo "--- Optional Analyzers (detected when present) ---"
# full-scan.sh uses APKiD, apkleaks, semgrep, mobsfscan, and readelf when
# installed. Nuclei is detected for analyst-led endpoint validation only.
check_optional_analyzer() {
    local bin="$1" desc="$2" hint="$3"
    if command -v "$bin" &>/dev/null; then
        echo -e "  ${GREEN}[OK]${NC} $bin - $desc"
    else
        echo -e "  ${YELLOW}[ - ]${NC} $bin not found - $desc"
        echo "        install: $hint"
    fi
}
check_optional_analyzer "apkid"     "DEX/ELF packer & anti-analysis fingerprinting (YARA)" "pipx install apkid  (or pip install apkid)"
check_optional_analyzer "apkleaks"  "curated secret/endpoint corpus scan of the APK"       "pipx install apkleaks"
check_optional_analyzer "semgrep"   "AST/taint SAST with MASTG rule packs"                 "pipx install semgrep   # rules: --config p/mobsfscan or mindedsecurity/mobile-security-rules"
check_optional_analyzer "mobsfscan" "MobSF static rules (AST + dataflow) over source"      "pipx install mobsfscan"
check_optional_analyzer "nuclei"    "analyst-led active endpoint validation (not run automatically)" "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
check_optional_analyzer "readelf"   "native .so hardening checks (NX/RELRO/canary)"        "sudo apt-get install -y binutils  (or: llvm)"

echo ""
echo "--- ADB Device Check ---"
ADB_DEVICE_BIN=""
if command -v adb &>/dev/null; then
    ADB_DEVICE_BIN="adb"
fi
if $IS_WSL && command -v adb.exe &>/dev/null; then
    WINDOWS_DEVICES=$(adb.exe devices 2>/dev/null | tr -d '\r' | awk 'NR>1 && $2=="device" {c++} END {print c+0}') || WINDOWS_DEVICES=0
    LINUX_DEVICES=0
    if [ -n "$ADB_DEVICE_BIN" ]; then
        LINUX_DEVICES=$(adb devices 2>/dev/null | tr -d '\r' | awk 'NR>1 && $2=="device" {c++} END {print c+0}') || LINUX_DEVICES=0
    fi
    if [ "$WINDOWS_DEVICES" -gt 0 ] && [ "$LINUX_DEVICES" -eq 0 ]; then
        ADB_DEVICE_BIN="adb.exe"
    fi
fi
if [ -n "$ADB_DEVICE_BIN" ]; then
    if $IS_WSL; then
        echo -e "  ${YELLOW}[WSL NOTE]${NC} Using $ADB_DEVICE_BIN for device discovery. If no device is shown, choose one of:"
        echo "      1. USB passthrough: usbipd (Windows) + usbip (WSL)"
        echo "         - Install on Windows: winget install usbipd"
        echo "         - Install on WSL: sudo apt install linux-tools-generic hwdata"
        echo "         - Then: usbipd list && usbipd bind --busid <BUSID> && usbipd attach --wsl --busid <BUSID>"
        echo "      2. Connect to Windows ADB server:"
        echo "         - Run ADB on Windows normally"
        echo "         - In WSL: export ADB_SERVER_SOCKET=tcp:host.docker.internal:5037"
        echo "         - Or: adb -H \$(ip route show default | awk '{print \$3}') devices"
        echo "      3. Use ADB over Wi-Fi: adb connect <device-ip>:5555"
    fi

    # Portable device count: skip the "List of devices attached" header (NR>1) and
    # blank lines (NF>=2), count remaining serial+status rows. Avoids GNU-only
    # `grep "\|"` alternation and always yields a number (0 when none).
    DEVICES=$("$ADB_DEVICE_BIN" devices 2>/dev/null | tr -d '\r' | awk 'NR>1 && $2=="device" {c++} END{print c+0}') || DEVICES=0
    if [ "${DEVICES:-0}" -gt 0 ]; then
        echo -e "  ${GREEN}[OK]${NC} $DEVICES device(s) connected:"
        "$ADB_DEVICE_BIN" devices -l 2>/dev/null | tr -d '\r' | grep -v "List" | grep -v "^$" | while read -r line; do
            echo "      $line"
        done || true
    else
        echo -e "  ${YELLOW}[~]${NC} No devices connected (needed for dynamic analysis)"
    fi
else
    echo -e "  ${RED}[X]${NC} adb not available"
fi

echo ""
echo "--- Frida Server Check ---"
if command -v frida &>/dev/null && [ -n "$ADB_DEVICE_BIN" ]; then
    FRIDA_VERSION=$(frida --version 2>/dev/null || echo "unknown")
    echo "  Frida client version: $FRIDA_VERSION"

    if "$ADB_DEVICE_BIN" shell "ls /data/local/tmp/frida-server" 2>/dev/null | grep -q frida 2>/dev/null; then
        echo -e "  ${GREEN}[OK]${NC} frida-server found on device"

        # Check architecture match
        DEVICE_ARCH=$("$ADB_DEVICE_BIN" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r' || true)
        if [ -n "$DEVICE_ARCH" ] && [ -n "$FRIDA_VERSION" ]; then
            echo "  Device architecture: $DEVICE_ARCH"
            echo "  Ensure frida-server binary matches this architecture."
            # Check if frida-server can actually run
            FRIDA_SERVER_TEST=$("$ADB_DEVICE_BIN" shell "/data/local/tmp/frida-server --version" 2>/dev/null | tr -d '\r' || true)
            if [ -n "$FRIDA_SERVER_TEST" ]; then
                echo -e "  ${GREEN}[OK]${NC} frida-server version: $FRIDA_SERVER_TEST"
                if [ "$FRIDA_VERSION" != "$FRIDA_SERVER_TEST" ]; then
                    echo -e "  ${YELLOW}[!]${NC} Version mismatch: client=$FRIDA_VERSION server=$FRIDA_SERVER_TEST"
                    echo "      Client and server versions should match for stability"
                fi
            else
                echo -e "  ${YELLOW}[!]${NC} frida-server found but could not execute (architecture mismatch or permissions?)"
            fi
        fi
    else
        echo -e "  ${YELLOW}[~]${NC} frida-server not found on device at /data/local/tmp/frida-server"
        echo "      Download from: https://github.com/frida/frida/releases"
        echo "      Match version $FRIDA_VERSION and device architecture (adb shell getprop ro.product.cpu.abi)"
    fi
fi

recalculate_missing_counts() {
    MISSING_REQUIRED=0
    MISSING_OPTIONAL=0

    for tool in java jadx apktool adb curl; do
        if ! command -v "$tool" &>/dev/null; then
            MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
        fi
    done

    if ! command -v python3 &>/dev/null; then
        MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
    else
        local python_version
        python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || echo "0")
        if ! android_pt_version_gte "$python_version" "3.10"; then
            MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
        fi
    fi

    for tool in frida objection mitmproxy mitmdump strings jq; do
        if ! command -v "$tool" &>/dev/null; then
            MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
        fi
    done

    if ! command -v pip3 &>/dev/null; then
        MISSING_OPTIONAL=$((MISSING_OPTIONAL + 1))
    fi
}

recalculate_missing_counts

echo ""
echo "=== Summary ==="
if [ "$MISSING_REQUIRED" -eq 0 ]; then
    echo -e "${GREEN}All required tools are installed.${NC}"
else
    echo -e "${RED}$MISSING_REQUIRED required tool(s) missing.${NC}"
    if ! $AUTO_INSTALL; then
        echo -e "Run with ${CYAN}--install${NC} to attempt automatic installation:"
        echo "  bash android-pt/scripts/check-deps.sh --install"
    fi
fi
if [ "$MISSING_OPTIONAL" -gt 0 ]; then
    echo -e "${YELLOW}$MISSING_OPTIONAL optional tool(s) not installed. Some features may be limited.${NC}"
fi

exit $MISSING_REQUIRED
