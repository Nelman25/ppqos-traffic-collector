#!/usr/bin/env bash
# Reversible Linux setup for ppqos-traffic-collector.
# Invoke as your normal desktop user (NEVER sudo ./setup.sh).

set -euo pipefail
export PATH="${PATH}:/usr/sbin:/sbin"

if [[ "${EUID}" -eq 0 ]]; then
  echo "[ERROR] Refusing to run setup.sh as root (EUID == 0)." >&2
  echo "Run ./setup.sh as your normal user; sudo is invoked only for package installs and ethtool." >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR_HOME="${HOME}/.ppqos_collector"
MANIFEST_PATH="${COLLECTOR_HOME}/install_manifest.json"
VENV_DIR="${COLLECTOR_HOME}/venv"
PROFILE_DIR="${COLLECTOR_HOME}/firefox_profile"
CHROME_PROFILE_DIR="${COLLECTOR_HOME}/chrome_profile"
DOWNLOADS_DIR="${COLLECTOR_HOME}/downloads_tmp"

mkdir -p "${COLLECTOR_HOME}"
chmod 700 "${COLLECTOR_HOME}"

echo "=== ppqos-traffic-collector Linux Setup ==="

# Detect package manager
PKG_MGR=""
if command -v pacman >/dev/null 2>&1; then
  PKG_MGR="pacman"
elif command -v apt-get >/dev/null 2>&1; then
  PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
  PKG_MGR="dnf"
else
  echo "[WARN] Unsupported package manager; missing system packages must be installed manually."
fi

# Helper: resolve distro package name for logical component
pkg_name_for() {
  local comp="$1"
  case "${PKG_MGR}:${comp}" in
    pacman:wireshark_tshark) echo "wireshark-cli" ;;
    apt:wireshark_tshark)    echo "tshark" ;;
    dnf:wireshark_tshark)    echo "wireshark-cli" ;;
    *:tcpdump)               echo "tcpdump" ;;
    *:ethtool)               echo "ethtool" ;;
    *:firefox)               echo "firefox" ;;
    *:chrome)                echo "chromium" ;;
    pacman:python3)          echo "python" ;;
    *:python3)               echo "python3" ;;
    *)                       echo "" ;;
  esac
}

# 1. Preexistence Probe (BEFORE installing anything)
PRE_TCPDUMP="false";     command -v tcpdump >/dev/null 2>&1 && PRE_TCPDUMP="true"
PRE_TSHARK="false";      command -v tshark >/dev/null 2>&1 && PRE_TSHARK="true"
PRE_ETHTOOL="false";     command -v ethtool >/dev/null 2>&1 && PRE_ETHTOOL="true"
PRE_FIREFOX="false";     command -v firefox >/dev/null 2>&1 && PRE_FIREFOX="true"
PRE_CHROME="false"
CHROME_BIN=""
for cb in google-chrome-stable google-chrome chromium chromium-browser; do
  if command -v "${cb}" >/dev/null 2>&1; then
    PRE_CHROME="true"
    CHROME_BIN="$(command -v "${cb}")"
    break
  fi
done
PRE_PYTHON="false"
PYTHON_BIN=""
for cand in python3.12 python3.11 python3.10 python3; do
  if command -v "${cand}" >/dev/null 2>&1; then
    if "${cand}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
      PRE_PYTHON="true"
      PYTHON_BIN="$(command -v "${cand}")"
      break
    fi
  fi
done

INST_TCPDUMP="false"
INST_TSHARK="false"
INST_ETHTOOL="false"
INST_FIREFOX="false"
INST_CHROME="false"
INST_PYTHON="false"

MISSING_COMPS=()
[[ "${PRE_TCPDUMP}" == "false" ]] && MISSING_COMPS+=("tcpdump")
[[ "${PRE_TSHARK}" == "false" ]]  && MISSING_COMPS+=("wireshark_tshark")
[[ "${PRE_ETHTOOL}" == "false" ]] && MISSING_COMPS+=("ethtool")
[[ "${PRE_FIREFOX}" == "false" ]] && MISSING_COMPS+=("firefox")
[[ "${PRE_CHROME}" == "false" ]]  && MISSING_COMPS+=("chrome")
[[ "${PRE_PYTHON}" == "false" ]]  && MISSING_COMPS+=("python3")

# 2. Targeted Install (ONLY missing components, after explicit confirmation)
if [[ "${#MISSING_COMPS[@]}" -gt 0 ]]; then
  MISSING_PKGS=()
  for c in "${MISSING_COMPS[@]}"; do
    p="$(pkg_name_for "${c}")"
    [[ -n "${p}" ]] && MISSING_PKGS+=("${p}")
  done
  echo "Missing tools detected: ${MISSING_COMPS[*]}"
  if [[ -z "${PKG_MGR}" ]]; then
    echo "[ERROR] Please install (${MISSING_COMPS[*]}) manually and re-run ./setup.sh." >&2
    exit 1
  fi
  read -r -p "Install missing packages via ${PKG_MGR} (${MISSING_PKGS[*]})? [y/N]: " REPLY
  if [[ ! "${REPLY}" =~ ^[Yy]$ ]]; then
    echo "Aborted by user."
    exit 1
  fi
  case "${PKG_MGR}" in
    pacman)
      sudo pacman -Sy --needed --noconfirm "${MISSING_PKGS[@]}"
      ;;
    apt)
      sudo apt-get update
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${MISSING_PKGS[@]}" python3-venv
      ;;
    dnf)
      sudo dnf install -y "${MISSING_PKGS[@]}"
      ;;
  esac
  for c in "${MISSING_COMPS[@]}"; do
    case "${c}" in
      tcpdump)          INST_TCPDUMP="true" ;;
      wireshark_tshark) INST_TSHARK="true" ;;
      ethtool)          INST_ETHTOOL="true" ;;
      firefox)          INST_FIREFOX="true" ;;
      chrome)           INST_CHROME="true" ;;
      python3)          INST_PYTHON="true" ;;
    esac
  done
  if [[ -z "${CHROME_BIN}" ]]; then
    for cb in google-chrome-stable google-chrome chromium chromium-browser; do
      if command -v "${cb}" >/dev/null 2>&1; then
        CHROME_BIN="$(command -v "${cb}")"
        break
      fi
    done
  fi
  if [[ -z "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="$(command -v python3)"
  fi
fi

# 3. Verify tshark >= 4.2.0 (Ubuntu 22.04 ships 3.6.2 which lacks HTTP/3 QPACK fields!)
TSHARK_VER_OK="$("${PYTHON_BIN}" -c '
import re, subprocess, sys
out = subprocess.check_output(["tshark", "--version"], text=True)
m = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", out.splitlines()[0])
ver = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
print(".".join(str(x) for x in ver))
sys.exit(0 if ver >= (4, 2, 0) else 1)
' || true)"
if ! "${PYTHON_BIN}" -c '
import re, subprocess, sys
out = subprocess.check_output(["tshark", "--version"], text=True)
m = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", out.splitlines()[0])
ver = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
sys.exit(0 if ver >= (4, 2, 0) else 1)
'; then
  echo "[ERROR] Installed tshark (${TSHARK_VER_OK}) is older than required 4.2.0!" >&2
  echo "On Ubuntu 22.04, upgrade Wireshark via PPA first:" >&2
  echo "  sudo add-apt-repository -y ppa:wireshark-dev/stable" >&2
  echo "  sudo apt-get update && sudo apt-get install -y tshark" >&2
  exit 1
fi
echo "[OK] tshark ${TSHARK_VER_OK} (>= 4.2.0)"

# 4. Ensure python3-venv is available (Ubuntu/Debian splits ensurepip into python3-venv)
if ! "${PYTHON_BIN}" -c 'import venv, ensurepip' >/dev/null 2>&1; then
  if [[ "${PKG_MGR}" == "apt" ]]; then
    PY_VER_SHORT="$("${PYTHON_BIN}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
    echo "Python venv/ensurepip support is missing on this apt system."
    read -r -p "Install python3-venv / python${PY_VER_SHORT}-venv via apt? [y/N]: " REPLY_VENV
    if [[ ! "${REPLY_VENV}" =~ ^[Yy]$ ]]; then
      echo "Aborted by user."
      exit 1
    fi
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "python${PY_VER_SHORT}-venv" || \
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv
  else
    echo "[ERROR] ${PYTHON_BIN} lacks venv/ensurepip support. Install your distro's python-venv package and retry." >&2
    exit 1
  fi
fi

# Create isolated Python venv and install ppqos-traffic-collector
if [[ ! -d "${VENV_DIR}" ]]; then
  "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi
"${VENV_DIR}/bin/pip" install --upgrade pip >/dev/null
"${VENV_DIR}/bin/pip" install -e "${REPO_DIR}" >/dev/null
echo "[OK] Isolated venv ready at ${VENV_DIR}"

# 5. Onboarding prompts + NIC offload snapshot + idempotent install_manifest.json write
FIREFOX_BIN="$(command -v firefox)"
export PKG_MGR FIREFOX_BIN CHROME_BIN PYTHON_BIN
export PRE_TCPDUMP PRE_TSHARK PRE_ETHTOOL PRE_FIREFOX PRE_CHROME PRE_PYTHON
export INST_TCPDUMP INST_TSHARK INST_ETHTOOL INST_FIREFOX INST_CHROME INST_PYTHON
export PKG_TCPDUMP="$(pkg_name_for tcpdump)"
export PKG_TSHARK="$(pkg_name_for wireshark_tshark)"
export PKG_ETHTOOL="$(pkg_name_for ethtool)"
export PKG_FIREFOX="$(pkg_name_for firefox)"
export PKG_CHROME="$(pkg_name_for chrome)"
export PKG_PYTHON="$(pkg_name_for python3)"

COMPONENTS_JSON="$("${VENV_DIR}/bin/python" -c '
import json, os
def _c(pre, inst, pkg, path=None):
    return {
        "preexisting": os.environ[pre] == "true",
        "installed_by_collector": os.environ[inst] == "true",
        "installer": os.environ["PKG_MGR"] or None,
        "package_id": os.environ[pkg] or None,
        "path": path,
    }
print(json.dumps({
    "tcpdump": _c("PRE_TCPDUMP", "INST_TCPDUMP", "PKG_TCPDUMP"),
    "wireshark_tshark": _c("PRE_TSHARK", "INST_TSHARK", "PKG_TSHARK"),
    "ethtool": _c("PRE_ETHTOOL", "INST_ETHTOOL", "PKG_ETHTOOL"),
    "firefox": _c("PRE_FIREFOX", "INST_FIREFOX", "PKG_FIREFOX", os.environ["FIREFOX_BIN"]),
    "chrome": _c("PRE_CHROME", "INST_CHROME", "PKG_CHROME", os.environ.get("CHROME_BIN") or None),
    "python3": _c("PRE_PYTHON", "INST_PYTHON", "PKG_PYTHON", os.environ["PYTHON_BIN"]),
}))
')"

"${VENV_DIR}/bin/python" -m collector.manifest onboard \
  --os linux \
  --manifest "${MANIFEST_PATH}" \
  --venv-dir "${VENV_DIR}" \
  --profile-dir "${PROFILE_DIR}" \
  --chrome-profile-dir "${CHROME_PROFILE_DIR}" \
  --downloads-dir "${DOWNLOADS_DIR}" \
  --firefox-bin "${FIREFOX_BIN}" \
  --chrome-bin "${CHROME_BIN}" \
  --components-json "${COMPONENTS_JSON}"

# 6. One-time DRM & Login Init (Normal non-root user)
HAS_NETFLIX="$("${VENV_DIR}/bin/python" -m collector.manifest get-has-netflix --manifest "${MANIFEST_PATH}")"
LOGIN_URLS=(
  "https://open.spotify.com/"
  "https://accounts.google.com/"
  "https://discord.com/app"
  "https://teams.microsoft.com/"
  "https://app.zoom.us/wc"
)
if [[ "${HAS_NETFLIX}" == "true" ]]; then
  LOGIN_URLS+=("https://www.netflix.com/login")
fi

echo ""
echo "=== One-Time Firefox DRM & Login Initialization ==="
echo "This will open an isolated collector Firefox window with tabs for:"
echo "  - Spotify Web (leave open ~15s so Firefox downloads Widevine DRM automatically)"
echo "  - Google (Meet + Drive), Discord Web, MS Teams, Zoom Web$( [[ "${HAS_NETFLIX}" == "true" ]] && echo ", Netflix" )"
read -r -p "Launch isolated Firefox now? [Y/n]: " LAUNCH_FF
if [[ ! "${LAUNCH_FF}" =~ ^[Nn]$ ]]; then
  echo ""
  echo "--------------------------------------------------------------------------"
  echo "  [WAITING] Isolated Firefox is now open."
  echo "  1. Sign in once to each platform tab you will capture."
  echo "  2. Wait ~15s on Spotify (or check about:addons -> Plugins -> Widevine)."
  echo "  3. When finished, CLOSE the isolated Firefox window to continue setup."
  echo "--------------------------------------------------------------------------"
  "${FIREFOX_BIN}" --no-remote --profile "${PROFILE_DIR}" "${LOGIN_URLS[@]}" >/dev/null 2>&1 || true
  "${VENV_DIR}/bin/python" -m collector.manifest mark-drm-initialized --manifest "${MANIFEST_PATH}"
  echo "[OK] Recorded drm_initialized=true in ${MANIFEST_PATH}"
fi

# 7. One-time isolated Chrome/Chromium login for Messenger Call (Facebook Messages)
if [[ -n "${CHROME_BIN}" ]]; then
  echo ""
  echo "=== One-Time Chrome/Chromium Login for Messenger Call ==="
  echo "Meta blocks Firefox WebRTC calls, so Messenger Call runs in an isolated Chrome/Chromium profile."
  read -r -p "Launch isolated Chrome/Chromium to sign into Facebook Messages now? [Y/n]: " LAUNCH_CH
  if [[ ! "${LAUNCH_CH}" =~ ^[Nn]$ ]]; then
    echo "  [WAITING] Sign in to Facebook Messages, then CLOSE the isolated Chrome/Chromium window."
    "${CHROME_BIN}" --user-data-dir="${CHROME_PROFILE_DIR}" --no-first-run --no-default-browser-check "https://www.facebook.com/messages" >/dev/null 2>&1 || true
  fi
fi

echo ""
echo "[DONE] Linux setup complete!"
echo "  Check progress : ${VENV_DIR}/bin/ppqos-status"
echo "  Start collector: ${VENV_DIR}/bin/ppqos-collect"
echo "  Teardown later : ./cleanup.sh"
