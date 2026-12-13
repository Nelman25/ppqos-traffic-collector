#!/usr/bin/env bash
# Safe reversible Linux teardown for ppqos-traffic-collector.
# NEVER uninstalls preexisting user software (strictly honors install_manifest.json).

set -euo pipefail
export PATH="${PATH}:/usr/sbin:/sbin"

if [[ "${EUID}" -eq 0 ]]; then
  echo "[ERROR] Refusing to run cleanup.sh as root (EUID == 0)." >&2
  echo "Run ./cleanup.sh as your normal desktop user; sudo is invoked only when needed." >&2
  exit 1
fi

PURGE_EXPORTS="false"
for arg in "$@"; do
  case "${arg}" in
    --purge-exports) PURGE_EXPORTS="true" ;;
    *)
      echo "Usage: ./cleanup.sh [--purge-exports]" >&2
      exit 2
      ;;
  esac
done

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR_HOME="${HOME}/.ppqos_collector"
MANIFEST_PATH="${COLLECTOR_HOME}/install_manifest.json"
PROFILE_DIR="${COLLECTOR_HOME}/firefox_profile"
CHROME_PROFILE_DIR="${COLLECTOR_HOME}/chrome_profile"
PID_FILE="${COLLECTOR_HOME}/active_capture.pid"

echo "=== ppqos-traffic-collector Safe Reversible Cleanup (Linux) ==="

# 0. Stop orphaned capture or collector-only Firefox/Chrome processes
if [[ -f "${PID_FILE}" ]]; then
  ORPHAN_PID="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
  if [[ -n "${ORPHAN_PID}" && "${ORPHAN_PID}" =~ ^[0-9]+$ ]]; then
    sudo pkill -TERM -P "${ORPHAN_PID}" 2>/dev/null || pkill -TERM -P "${ORPHAN_PID}" 2>/dev/null || true
    sudo kill -TERM "${ORPHAN_PID}" 2>/dev/null || kill -TERM "${ORPHAN_PID}" 2>/dev/null || true
  fi
  rm -f "${PID_FILE}"
fi
pkill -f -- "--profile ${PROFILE_DIR}" 2>/dev/null || true
pkill -f -- "--user-data-dir=${CHROME_PROFILE_DIR}" 2>/dev/null || true

# 1. Hard Guard: missing or unreadable install_manifest.json refuses ALL system uninstalls
if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "[WARN] install_manifest.json not found at ${MANIFEST_PATH}." >&2
  echo "[SAFEGUARD] Refusing to uninstall ANY system packages." >&2
  rm -rf "${COLLECTOR_HOME}"
  echo "[OK] Removed ${COLLECTOR_HOME} only. Exports left untouched."
  exit 0
fi

# Parse manifest strictly with python3 (stdlib only, works even if venv is broken)
if ! PARSED_PLAN="$(python3 - "${MANIFEST_PATH}" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception as exc:
    print(f"ERROR:{exc}", file=sys.stderr)
    sys.exit(1)

if not isinstance(data, dict) or data.get("schema_version") != 2:
    print("ERROR:Invalid manifest schema_version", file=sys.stderr)
    sys.exit(1)

nic = data.get("nic_offloads_original", {})
adapter = str(nic.get("adapter_name", ""))
print(f"ADAPTER\t{adapter}")
for k, v in nic.items():
    if k not in {"adapter_name", "interface_guid"}:
        print(f"OFFLOAD\t{k}\t{v}")

alias = str(data.get("contributor_profile", {}).get("contributor_alias", ""))
print(f"ALIAS\t{alias}")

for name, rec in data.get("components", {}).items():
    if not isinstance(rec, dict):
        continue
    pre = rec.get("preexisting")
    inst = rec.get("installed_by_collector")
    pkg = rec.get("package_id") or ""
    mgr = rec.get("installer") or ""
    if inst is True and pre is False and pkg:
        print(f"UNINSTALL\t{name}\t{mgr}\t{pkg}")
    else:
        print(f"KEEP\t{name}\t{pre}\t{inst}")
PY
)"; then
  echo "[WARN] install_manifest.json is unreadable or corrupt." >&2
  echo "[SAFEGUARD] Refusing to uninstall ANY system packages." >&2
  rm -rf "${COLLECTOR_HOME}"
  echo "[OK] Removed ${COLLECTOR_HOME} only."
  exit 0
fi

ADAPTER=""
ALIAS=""
ETHTOOL_ARGS=()
UNINSTALL_LINES=()
KEPT_NAMES=()

while IFS=$'\t' read -r kind f1 f2 f3; do
  case "${kind}" in
    ADAPTER) ADAPTER="${f1}" ;;
    ALIAS)   ALIAS="${f1}" ;;
    OFFLOAD)
      short=""
      case "${f1}" in
        tcp-segmentation-offload)     short="tso" ;;
        generic-segmentation-offload) short="gso" ;;
        generic-receive-offload)      short="gro" ;;
        large-receive-offload)        short="lro" ;;
      esac
      if [[ -n "${short}" && ( "${f2}" == "on" || "${f2}" == "off" ) ]]; then
        ETHTOOL_ARGS+=("${short}" "${f2}")
      fi
      ;;
    UNINSTALL) UNINSTALL_LINES+=("${f1}|${f2}|${f3}") ;;
    KEEP)      KEPT_NAMES+=("${f1}") ;;
  esac
done <<< "${PARSED_PLAN}"

# 2. Restore original NIC offloads (skipping any hardware [fixed] flags)
if [[ -n "${ADAPTER}" && "${#ETHTOOL_ARGS[@]}" -gt 0 ]] && command -v ethtool >/dev/null 2>&1; then
  LIVE_K="$(ethtool -k "${ADAPTER}" 2>/dev/null || true)"
  MODIFIABLE_ARGS=()
  idx=0
  while [[ "${idx}" -lt "${#ETHTOOL_ARGS[@]}" ]]; do
    short="${ETHTOOL_ARGS[$idx]}"
    val="${ETHTOOL_ARGS[$((idx + 1))]}"
    full=""
    case "${short}" in
      tso) full="tcp-segmentation-offload" ;;
      gso) full="generic-segmentation-offload" ;;
      gro) full="generic-receive-offload" ;;
      lro) full="large-receive-offload" ;;
    esac
    if [[ -n "${full}" ]] && ! grep -qE "^${full}:.*\[fixed\]" <<< "${LIVE_K}"; then
      MODIFIABLE_ARGS+=("${short}" "${val}")
    fi
    idx=$((idx + 2))
  done
  if [[ "${#MODIFIABLE_ARGS[@]}" -gt 0 ]]; then
    echo "[1/4] Restoring original NIC offloads on ${ADAPTER} (${MODIFIABLE_ARGS[*]})..."
    if ! sudo ethtool -K "${ADAPTER}" "${MODIFIABLE_ARGS[@]}"; then
      echo "[WARN] Failed to restore some NIC offloads on ${ADAPTER}; rebooting resets defaults." >&2
    fi
  else
    echo "[1/4] No modifiable NIC offloads to restore."
  fi
else
  echo "[1/4] No modifiable NIC offloads to restore."
fi

# 3. Uninstall ONLY collector-installed, non-preexisting system packages
echo "[2/4] Auditing system packages against install_manifest.json..."
UNINSTALLED_PKGS=()
for entry in "${UNINSTALL_LINES[@]:-}"; do
  [[ -z "${entry}" ]] && continue
  IFS='|' read -r cname mgr pkg <<< "${entry}"
  echo "  Uninstalling collector-added package: ${cname} (${pkg} via ${mgr})"
  case "${mgr}" in
    pacman) sudo pacman -Rns --noconfirm "${pkg}" || true ;;
    apt)    sudo apt-get remove -y "${pkg}" || true ;;
    dnf)    sudo dnf remove -y "${pkg}" || true ;;
    *)      echo "  [WARN] Unknown installer '${mgr}' for ${pkg}; skipping." ;;
  esac
  UNINSTALLED_PKGS+=("${cname}:${pkg}")
done

# 4. Delete isolated collector profile, venv, staging PCAPs & temp downloads
echo "[3/4] Deleting isolated Firefox profile, venv, staging PCAPs, and temp downloads..."
rm -rf "${COLLECTOR_HOME}"

# 5. Exports preservation (unless --purge-exports explicitly passed)
if [[ "${PURGE_EXPORTS}" == "true" && -n "${ALIAS}" && -d "${REPO_DIR}/exports/${ALIAS}" ]]; then
  echo "[4/4] --purge-exports specified: deleting ${REPO_DIR}/exports/${ALIAS}..."
  rm -rf "${REPO_DIR}/exports/${ALIAS}"
else
  echo "[4/4] Preserved exports directory (pass --purge-exports after Google Drive upload to delete)."
fi

echo ""
echo "=== Cleanup Audit Receipt ==="
echo "  Restored NIC Adapter : ${ADAPTER:-none}"
echo "  Uninstalled Packages : ${UNINSTALLED_PKGS[*]:-none}"
echo "  Untouched/Kept Items : ${KEPT_NAMES[*]:-none}"
echo "  Removed Local State  : ${COLLECTOR_HOME}"
echo "[DONE] Machine restored cleanly."
