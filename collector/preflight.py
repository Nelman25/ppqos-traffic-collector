"""Pre-flight guardrails: Startup Hygiene Sweeper, privilege/VPN/tshark checks, and NIC offloads."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from collector.capture import CaptureError, find_dumpcap_binary, signal_linux_pid_tree
from collector.manifest import DEFAULT_HOME_DIR
from collector.schemas import (
    MIN_TSHARK_VERSION,
    HygieneReport,
    OffloadState,
    normalize_ip,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

TROUBLESHOOTING_GUIDE_REF: Final[str] = "docs/guides/troubleshooting-nic-offloading.md"
COLLECTOR_PID_FILENAME: Final[str] = "collector.pid"
LINUX_SBIN_DIRS: Final[tuple[Path, ...]] = (Path("/usr/sbin"), Path("/sbin"))

LINUX_VPN_PREFIXES: Final[tuple[str, ...]] = (
    "tun",
    "tap",
    "wg",
    "warp",
    "tailscale",
    "nordlynx",
    "ppp",
)
WINDOWS_VPN_KEYWORDS: Final[tuple[str, ...]] = (
    "wireguard",
    "tap-windows",
    "wintun",
    "cloudflarewarp",
    "tailscale",
    "nordlynx",
    "openvpn",
    "cisco anyconnect",
)

LINUX_ETHTOOL_TO_SHORT: Final[dict[str, str]] = {
    "tcp-segmentation-offload": "tso",
    "generic-segmentation-offload": "gso",
    "generic-receive-offload": "gro",
    "large-receive-offload": "lro",
}

TSHARK_VERSION_RE: Final[re.Pattern[str]] = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")


class PreflightError(RuntimeError):
    """Raised when a mandatory pre-flight guardrail fails."""


class OffloadBlockedError(PreflightError):
    """Raised when TCP or UDP NIC offloads remain enabled after disable attempt."""


def assert_not_root_on_linux() -> None:
    """Hard-block launching ppqos-collect as root on Linux (protects Firefox audio/profile)."""
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        raise PreflightError(
            "Refusing to run ppqos-collect as root (euid == 0). "
            "Run as your normal desktop user; sudo is invoked only for ethtool and tcpdump -Z."
        )


def verify_linux_sudo(*, platform_name: str | None = None) -> None:
    """Validate and refresh cached Linux sudo credentials via ``sudo -v``.

    Ensures background ``sudo tcpdump`` / ``sudo kill -INT`` and ``sudo ethtool`` never
    stall waiting for a password prompt. No-op on non-Linux platforms.
    """
    plat: str = (platform_name or sys.platform).lower()
    if not plat.startswith("linux"):
        return
    try:
        proc: subprocess.CompletedProcess[bytes] = subprocess.run(["sudo", "-v"], check=False)
    except OSError as exc:
        raise PreflightError(f"Failed to invoke sudo -v on Linux: {exc}") from exc
    if proc.returncode != 0:
        raise PreflightError(
            "Linux sudo authentication failed (sudo -v exited non-zero). "
            "Sudo is required solely for ethtool and tcpdump -Z."
        )


def _find_linux_tool(name: str) -> str | None:
    """Locate a Linux CLI tool via PATH or standard /usr/sbin and /sbin directories."""
    found: str | None = shutil.which(name)
    if found is not None:
        return found
    for sbin_dir in LINUX_SBIN_DIRS:
        candidate: Path = sbin_dir / name
        if candidate.is_file():
            return str(candidate)
    return None


def locate_chrome_binary(
    configured: str | None = None,
    *,
    platform_name: str | None = None,
) -> Path | None:
    """Locate Google Chrome or Chromium binary for Messenger Call captures."""
    if configured:
        cand = Path(configured)
        if cand.is_file():
            return cand
        found_cfg: str | None = shutil.which(configured)
        if found_cfg is not None:
            return Path(found_cfg)

    plat: str = (platform_name or sys.platform).lower()
    if plat.startswith("win"):
        win_candidates: list[Path] = [
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ]
        local_app_data: str = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            win_candidates.append(Path(local_app_data) / "Google" / "Chrome" / "Application" / "chrome.exe")
        for win_path in win_candidates:
            if win_path.is_file():
                return win_path
        found_win: str | None = shutil.which("chrome") or shutil.which("chrome.exe")
        return Path(found_win) if found_win else None

    for name in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser"):
        found_linux: str | None = shutil.which(name)
        if found_linux is not None:
            return Path(found_linux)
    return None


def verify_required_tools(
    firefox_binary: Path,
    *,
    platform_name: str | None = None,
) -> None:
    """Verify required OS capture/browser binaries and Windows Npcap service are ready."""
    plat: str = (platform_name or sys.platform).lower()
    firefox_found: bool = firefox_binary.is_file() or (shutil.which(str(firefox_binary)) is not None)
    if not firefox_found:
        raise PreflightError(
            f"Firefox binary not found at {firefox_binary}. Re-run setup or check install_manifest.json."
        )

    if plat.startswith("win"):
        try:
            find_dumpcap_binary()
        except CaptureError as exc:
            raise PreflightError(
                "dumpcap.exe not found in PATH or C:\\Program Files\\Wireshark\\. Re-run setup.ps1."
            ) from exc
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-Service -Name 'npcap' -ErrorAction SilentlyContinue).Status",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        status: str = proc.stdout.strip().lower()
        if proc.returncode != 0 or status != "running":
            raise PreflightError(
                f"Npcap service is not Running (status={status or 'missing'}). "
                "Re-run setup.ps1 in an Administrator PowerShell to install/start Npcap."
            )
        return

    missing: list[str] = [tool for tool in ("tcpdump", "ethtool") if _find_linux_tool(tool) is None]
    if missing:
        raise PreflightError(
            f"Missing required Linux tool(s) in PATH: {', '.join(missing)}. Re-run ./setup.sh."
        )


def parse_tshark_version_output(output: str) -> tuple[int, int, int]:
    """Parse semantic version tuple (major, minor, patch) from ``tshark --version`` output."""
    first_line: str = output.splitlines()[0] if output.splitlines() else output
    match = TSHARK_VERSION_RE.search(first_line)
    if match is None:
        raise PreflightError(f"Could not parse tshark version from output: {first_line!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def verify_tshark_version(tshark_bin: Path) -> tuple[int, int, int]:
    """Verify ``tshark --version`` meets ``>= 4.2.0``."""
    try:
        proc: subprocess.CompletedProcess[str] = subprocess.run(
            [str(tshark_bin), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise PreflightError(f"Failed to invoke tshark at {tshark_bin}: {exc}") from exc

    version: tuple[int, int, int] = parse_tshark_version_output(proc.stdout)
    if version < MIN_TSHARK_VERSION:
        raise PreflightError(
            f"tshark {version[0]}.{version[1]}.{version[2]} is below minimum required "
            f"{MIN_TSHARK_VERSION[0]}.{MIN_TSHARK_VERSION[1]}.{MIN_TSHARK_VERSION[2]}."
        )
    return version


def match_vpn_adapter_names(
    adapter_names: Iterable[str],
    platform_name: str | None = None,
) -> list[str]:
    """Return adapter names matching Linux or Windows VPN/tunnel patterns."""
    plat: str = (platform_name or sys.platform).lower()
    matched: list[str] = []
    for raw_name in adapter_names:
        name: str = raw_name.strip()
        lowered: str = name.lower()
        if not lowered:
            continue
        if plat.startswith("win"):
            if any(kw in lowered for kw in WINDOWS_VPN_KEYWORDS):
                matched.append(name)
        else:
            if any(lowered.startswith(prefix) for prefix in LINUX_VPN_PREFIXES):
                matched.append(name)
    return matched


def detect_active_vpn_adapters() -> list[str]:
    """Inspect active OS network interfaces and return any matched VPN/tunnel adapters."""
    if sys.platform.startswith("win"):
        ps_cmd: str = (
            "Get-NetAdapter | Where-Object Status -eq 'Up' | "
            "ForEach-Object { \"$($_.Name) | $($_.InterfaceDescription)\" }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        names: list[str] = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return match_vpn_adapter_names(names, platform_name="win32")

    proc = subprocess.run(
        ["ip", "-o", "link", "show", "up"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    linux_names: list[str] = []
    for line in proc.stdout.splitlines():
        parts: list[str] = line.split(":")
        if len(parts) >= 2:
            linux_names.append(parts[1].strip().split("@", 1)[0])
    return match_vpn_adapter_names(linux_names, platform_name="linux")


def parse_ethtool_offloads(iface: str, output: str) -> OffloadState:
    """Parse ``ethtool -k <iface>`` output for TSO/GSO/GRO/LRO and [fixed] markers."""
    flags: dict[str, str] = {}
    fixed: set[str] = set()
    for line in output.splitlines():
        if ":" not in line:
            continue
        key_raw, val_raw = line.split(":", 1)
        key: str = key_raw.strip().lower()
        if key not in LINUX_ETHTOOL_TO_SHORT:
            continue
        val_clean: str = val_raw.strip().lower()
        is_fixed: bool = "[fixed]" in val_clean
        state_token: str = val_clean.split()[0] if val_clean.split() else "off"
        flags[key] = state_token
        if is_fixed:
            fixed.add(key)
    return OffloadState(adapter_name=iface, flags=flags, fixed_flags=frozenset(fixed))


def parse_windows_offloads_json(iface: str, payload: str) -> OffloadState:
    """Parse JSON snapshot from Windows PowerShell TCP+UDP offload query."""
    raw: Any = json.loads(payload)
    if not isinstance(raw, dict):
        raise PreflightError(f"Expected JSON object for Windows offload state on {iface}")
    flags: dict[str, str] = {}
    fixed: set[str] = set()
    for key, val in raw.items():
        if key in {"adapter_name", "interface_guid"}:
            continue
        str_val: str = str(val).strip()
        flags[str(key)] = str_val
        if str_val.lower() in {"unsupported", "notpresent", "n/a"}:
            fixed.add(str(key))
    return OffloadState(adapter_name=iface, flags=flags, fixed_flags=frozenset(fixed))


def offload_state_enabled_flags(state: OffloadState) -> list[str]:
    """Return names of offload flags currently enabled (unsafe for wire-accurate capture)."""
    enabled: list[str] = []
    for name, value in state.flags.items():
        lowered: str = value.strip().lower()
        if lowered in {"on", "enabled", "true", "1"}:
            enabled.append(name)
    return enabled


def build_ethtool_disable_args(iface: str, current: OffloadState) -> list[str]:
    """Build ``sudo ethtool -K`` command toggling ONLY modifiable flags currently ON."""
    args: list[str] = []
    for full_name, short_name in LINUX_ETHTOOL_TO_SHORT.items():
        if full_name in current.fixed_flags:
            continue
        if current.flags.get(full_name, "").strip().lower() == "on":
            args.extend([short_name, "off"])
    if not args:
        return []
    return ["sudo", "ethtool", "-K", iface, *args]


def build_ethtool_restore_args(iface: str, original: OffloadState) -> list[str]:
    """Build ``sudo ethtool -K`` command restoring modifiable original flags."""
    args: list[str] = []
    for full_name, short_name in LINUX_ETHTOOL_TO_SHORT.items():
        if full_name in original.fixed_flags:
            continue
        orig_val: str = original.flags.get(full_name, "").strip().lower()
        if orig_val in {"on", "off"}:
            args.extend([short_name, orig_val])
    if not args:
        return []
    return ["sudo", "ethtool", "-K", iface, *args]


def _ps_single_quote(value: str) -> str:
    """Safely quote a string as a PowerShell single-quoted literal."""
    return "'" + value.replace("'", "''") + "'"


def _build_windows_elevated_ps_cmd(script_path: Path) -> list[str]:
    """Build UAC-elevated Start-Process PowerShell command safe for spaces and apostrophes."""
    quoted_file: str = _ps_single_quote(f'"{script_path}"')
    ps_launcher: str = (
        "$p = Start-Process powershell -Verb RunAs -Wait -PassThru "
        f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{quoted_file}); "
        "exit $p.ExitCode"
    )
    return ["powershell", "-NoProfile", "-Command", ps_launcher]


def inspect_nic_offloads(iface: str) -> OffloadState:
    """Query current TCP + UDP NIC offload flags on Linux or Windows."""
    if sys.platform.startswith("win"):
        iface_lit: str = _ps_single_quote(iface)
        ps_script: str = (
            f"$n = {iface_lit}; "
            "$lso = Get-NetAdapterLso -Name $n -ErrorAction SilentlyContinue; "
            "$rsc = Get-NetAdapterRsc -Name $n -ErrorAction SilentlyContinue; "
            "$adv = Get-NetAdapterAdvancedProperty -Name $n -ErrorAction SilentlyContinue; "
            "$uso4 = ($adv | Where-Object RegistryKeyword -eq '*USOIPv4' | Select-Object -First 1); "
            "$uso6 = ($adv | Where-Object RegistryKeyword -eq '*USOIPv6' | Select-Object -First 1); "
            "$uro = ($adv | Where-Object RegistryKeyword -eq '*URO' | Select-Object -First 1); "
            "$obj = [ordered]@{ "
            "lso_v2_ipv4 = if ($lso) { if ($lso.IPv4Enabled) { 'Enabled' } else { 'Disabled' } } else { 'Unsupported' }; "
            "lso_v2_ipv6 = if ($lso) { if ($lso.IPv6Enabled) { 'Enabled' } else { 'Disabled' } } else { 'Unsupported' }; "
            "rsc_ipv4 = if ($rsc) { if ($rsc.IPv4Enabled) { 'Enabled' } else { 'Disabled' } } else { 'Unsupported' }; "
            "rsc_ipv6 = if ($rsc) { if ($rsc.IPv6Enabled) { 'Enabled' } else { 'Disabled' } } else { 'Unsupported' }; "
            "uso_ipv4 = if ($uso4 -and $uso4.DisplayValue) { $uso4.DisplayValue } else { 'Unsupported' }; "
            "uso_ipv6 = if ($uso6 -and $uso6.DisplayValue) { $uso6.DisplayValue } else { 'Unsupported' }; "
            "uro = if ($uro -and $uro.DisplayValue) { $uro.DisplayValue } else { 'Unsupported' } "
            "}; $obj | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        return parse_windows_offloads_json(iface, proc.stdout)

    ethtool_bin: str = _find_linux_tool("ethtool") or "ethtool"
    proc = subprocess.run(
        [ethtool_bin, "-k", iface],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return parse_ethtool_offloads(iface, proc.stdout)


def _run_windows_elevated_ps(script_body: str) -> None:
    """Execute a short PowerShell script with a single UAC elevation prompt."""
    fd, tmp_name = tempfile.mkstemp(prefix="ppqos_offload_", suffix=".ps1")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(script_body)
        subprocess.run(_build_windows_elevated_ps_cmd(tmp_path), check=True)
    finally:
        tmp_path.unlink(missing_ok=True)


def _write_dirty_offload_marker(path: Path, state: OffloadState) -> None:
    """Persist original offload snapshot before disabling so crashes restore cleanly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "adapter_name": state.adapter_name,
        "flags": dict(state.flags),
        "fixed_flags": sorted(state.fixed_flags),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _build_windows_disable_ps(iface: str, initially_enabled: list[str]) -> str:
    """Build PowerShell body disabling only currently enabled TCP/UDP offloads."""
    ps_lines: list[str] = [f"$n = {_ps_single_quote(iface)}"]
    if any(k.startswith("lso_") for k in initially_enabled):
        ps_lines.append("Disable-NetAdapterLso -Name $n -IPv4 -IPv6 -ErrorAction SilentlyContinue")
    if any(k.startswith("rsc_") for k in initially_enabled):
        ps_lines.append("Disable-NetAdapterRsc -Name $n -IPv4 -IPv6 -ErrorAction SilentlyContinue")
    if any(k in {"uso_ipv4", "uso_ipv6", "uro"} for k in initially_enabled):
        ps_lines.append(
            "Get-NetAdapterAdvancedProperty -Name $n | Where-Object RegistryKeyword -match 'Uso|Uro' "
            "| Set-NetAdapterAdvancedProperty -RegistryValue 0 -ErrorAction SilentlyContinue"
        )
    return "\n".join(ps_lines) + "\n"


def _build_windows_restore_ps(iface: str, original: OffloadState) -> str | None:
    """Build PowerShell body restoring previously enabled TCP/UDP offloads, or None."""
    ps_lines: list[str] = [f"$n = {_ps_single_quote(iface)}"]
    lso4: bool = original.flags.get("lso_v2_ipv4", "").lower() == "enabled"
    lso6: bool = original.flags.get("lso_v2_ipv6", "").lower() == "enabled"
    if lso4 or lso6:
        lso_args: str = (" -IPv4" if lso4 else "") + (" -IPv6" if lso6 else "")
        ps_lines.append(f"Enable-NetAdapterLso -Name $n{lso_args} -ErrorAction SilentlyContinue")
    rsc4: bool = original.flags.get("rsc_ipv4", "").lower() == "enabled"
    rsc6: bool = original.flags.get("rsc_ipv6", "").lower() == "enabled"
    if rsc4 or rsc6:
        rsc_args: str = (" -IPv4" if rsc4 else "") + (" -IPv6" if rsc6 else "")
        ps_lines.append(f"Enable-NetAdapterRsc -Name $n{rsc_args} -ErrorAction SilentlyContinue")
    for key, reg_kw in (
        ("uso_ipv4", "*USOIPv4"),
        ("uso_ipv6", "*USOIPv6"),
        ("uro", "*URO"),
    ):
        if original.flags.get(key, "").lower() == "enabled":
            ps_lines.append(
                f"Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword '{reg_kw}' "
                "-RegistryValue 1 -ErrorAction SilentlyContinue"
            )
    return ("\n".join(ps_lines) + "\n") if len(ps_lines) > 1 else None


def disable_and_verify_offloads(
    iface: str,
    current: OffloadState,
    dirty_marker_path: Path | None = None,
) -> OffloadState:
    """Disable modifiable ON offloads, re-query, and hard-stop if any flag remains ON."""
    initially_enabled: list[str] = offload_state_enabled_flags(current)
    if not initially_enabled:
        return current

    if dirty_marker_path is not None:
        _write_dirty_offload_marker(dirty_marker_path, current)

    if sys.platform.startswith("win"):
        _run_windows_elevated_ps(_build_windows_disable_ps(iface, initially_enabled))
    else:
        cmd: list[str] = build_ethtool_disable_args(iface, current)
        if cmd:
            subprocess.run(cmd, check=False)

    verified: OffloadState = inspect_nic_offloads(iface)
    still_on: list[str] = offload_state_enabled_flags(verified)
    if still_on:
        raise OffloadBlockedError(
            f"NIC offload flag(s) still ENABLED on {iface!r} after disable attempt: {still_on}. "
            f"Capture blocked to prevent jumbo-frame corruption. "
            f"Follow {TROUBLESHOOTING_GUIDE_REF} to disable manually."
        )
    return verified


def restore_nic_offloads(
    iface: str,
    original: OffloadState,
    dirty_marker_path: Path | None = None,
) -> None:
    """Restore original TCP+UDP NIC offloads and remove dirty-offload marker."""
    try:
        if sys.platform.startswith("win"):
            ps_body: str | None = _build_windows_restore_ps(iface, original)
            if ps_body is not None:
                _run_windows_elevated_ps(ps_body)
        else:
            cmd: list[str] = build_ethtool_restore_args(iface, original)
            if cmd:
                subprocess.run(cmd, check=False)
    finally:
        if dirty_marker_path is not None:
            dirty_marker_path.unlink(missing_ok=True)


def is_pid_running(pid: int) -> bool:
    """Return True iff OS process ``pid`` is currently alive (non-zombie)."""
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        kernel32: Any = getattr(ctypes, "windll", None)
        if kernel32 is None:
            return False
        handle: int = kernel32.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            ok: int = kernel32.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok and exit_code.value == 259)  # STILL_ACTIVE
        finally:
            kernel32.kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            stat_text: str = stat_path.read_text(encoding="utf-8", errors="ignore")
            rparen: int = stat_text.rfind(")")
            if rparen != -1 and stat_text[rparen + 2 : rparen + 3] == "Z":
                return False
        except OSError:
            pass
    return True


def is_collector_running(home_dir: Path = DEFAULT_HOME_DIR) -> bool:
    """Return True if an active ``ppqos-collect`` process holds ``collector.pid``."""
    lock_file: Path = home_dir / COLLECTOR_PID_FILENAME
    if not lock_file.is_file():
        return False
    try:
        pid: int = int(lock_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    if pid == os.getpid():
        return False
    return is_pid_running(pid)


def acquire_collector_lock(home_dir: Path = DEFAULT_HOME_DIR) -> Path:
    """Record current ``ppqos-collect`` PID; raise PreflightError if another instance is live."""
    if is_collector_running(home_dir):
        raise PreflightError(
            "Another ppqos-collect instance is already running. "
            "Close the existing collector session before starting a new one."
        )
    home_dir.mkdir(parents=True, exist_ok=True)
    lock_file: Path = home_dir / COLLECTOR_PID_FILENAME
    lock_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
    return lock_file


def release_collector_lock(home_dir: Path = DEFAULT_HOME_DIR) -> None:
    """Release ``collector.pid`` if owned by the current process."""
    lock_file: Path = home_dir / COLLECTOR_PID_FILENAME
    if not lock_file.is_file():
        return
    try:
        pid: int = int(lock_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        lock_file.unlink(missing_ok=True)
        return
    if pid == os.getpid():
        lock_file.unlink(missing_ok=True)


def _terminate_orphan_pid(pid: int) -> bool:
    """Best-effort termination of an orphaned capture PID (including Linux sudo tcpdump)."""
    if sys.platform.startswith("win"):
        try:
            proc = subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, check=False)
            return proc.returncode == 0
        except OSError:
            return False
    return signal_linux_pid_tree(pid, signal.SIGTERM, "TERM", uses_sudo=True)


def _sweep_directory(directory: Path, label: str) -> list[Path]:
    """Remove all immediate entries inside ``directory`` and return removed paths."""
    removed: list[Path] = []
    if not directory.is_dir():
        return removed
    for entry in sorted(directory.iterdir()):
        try:
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink(missing_ok=True)
            removed.append(entry)
        except OSError as exc:
            logger.warning("Could not sweep %s entry %s: %s", label, entry, exc)
    return removed


def _restore_dirty_offload_marker(dirty_marker: Path) -> bool:
    """Restore NIC offloads recorded in ``offload_dirty.json`` after a crash."""
    if not dirty_marker.is_file():
        return False
    try:
        raw: Any = json.loads(dirty_marker.read_text(encoding="utf-8"))
        state = OffloadState(
            adapter_name=str(raw["adapter_name"]),
            flags={str(k): str(v) for k, v in raw["flags"].items()},
            fixed_flags=frozenset(str(x) for x in raw.get("fixed_flags", [])),
        )
        restore_nic_offloads(state.adapter_name, state, dirty_marker_path=dirty_marker)
        return True
    except Exception as exc:
        logger.warning("Failed to restore dirty NIC offloads on startup: %s", exc)
        return False


def run_startup_hygiene_sweeper(home_dir: Path = DEFAULT_HOME_DIR) -> HygieneReport:
    """Clean orphaned capture PIDs, abandoned staging/downloads, and dirty offload markers.

    Skips sweeping if another live ``ppqos-collect`` holds ``collector.pid`` so running
    ``ppqos-status`` in a second terminal never disrupts an active capture.
    """
    if is_collector_running(home_dir):
        logger.info("Active ppqos-collect session detected; skipping startup hygiene sweeper.")
        return HygieneReport()

    killed_pids: list[int] = []
    pid_file: Path = home_dir / "active_capture.pid"
    if pid_file.is_file():
        try:
            pid_val: int = int(pid_file.read_text(encoding="utf-8").strip())
            if _terminate_orphan_pid(pid_val):
                killed_pids.append(pid_val)
        except (OSError, ValueError):
            pass
        pid_file.unlink(missing_ok=True)

    removed_staging: list[Path] = _sweep_directory(home_dir / "staging", "staging")
    removed_downloads: list[Path] = _sweep_directory(home_dir / "downloads_tmp", "temp download")
    restored_dirty: bool = _restore_dirty_offload_marker(home_dir / "offload_dirty.json")

    return HygieneReport(
        killed_pids=tuple(killed_pids),
        removed_staging_dirs=tuple(removed_staging),
        removed_download_files=tuple(removed_downloads),
        restored_dirty_offloads=restored_dirty,
    )


def load_or_require_idle_baseline(
    network_group_tag: str,
    isp_tag: str,
    home_dir: Path = DEFAULT_HOME_DIR,
    refresh: bool = False,
) -> frozenset[str] | None:
    """Load cached idle_remote_ips for (network_group_tag, isp_tag), or return None."""
    if refresh:
        return None
    baseline_path: Path = home_dir / "idle_baseline.json"
    if not baseline_path.is_file():
        return None
    try:
        raw: Any = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("network_group_tag") != network_group_tag or raw.get("isp_tag") != isp_tag:
        return None
    raw_ips: Any = raw.get("idle_remote_ips", [])
    if not isinstance(raw_ips, list):
        return None
    return frozenset(normalize_ip(str(ip)) for ip in raw_ips if str(ip).strip())


def save_idle_baseline(
    network_group_tag: str,
    isp_tag: str,
    idle_remote_ips: frozenset[str],
    home_dir: Path = DEFAULT_HOME_DIR,
) -> Path:
    """Cache idle_remote_ips locally in ~/.ppqos_collector/idle_baseline.json (gitignored)."""
    home_dir.mkdir(parents=True, exist_ok=True)
    baseline_path: Path = home_dir / "idle_baseline.json"
    payload: dict[str, Any] = {
        "network_group_tag": network_group_tag,
        "isp_tag": isp_tag,
        "captured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "idle_remote_ips": sorted(normalize_ip(ip) for ip in idle_remote_ips),
    }
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return baseline_path
