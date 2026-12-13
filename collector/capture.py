"""Cross-OS packet capture controller (Linux tcpdump -Z / Windows dumpcap.exe)."""

from __future__ import annotations

import getpass
import ipaddress
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from collector.manifest import DEFAULT_HOME_DIR
from collector.schemas import ActiveInterface, normalize_ip

logger: Final[logging.Logger] = logging.getLogger(__name__)

UNIVERSAL_BPF: Final[str] = "(ip or ip6) and (tcp or udp)"

WINDOWS_DUMPCAP_CANDIDATES: Final[tuple[Path, ...]] = (
    Path(r"C:\Program Files\Wireshark\dumpcap.exe"),
    Path(r"C:\Program Files (x86)\Wireshark\dumpcap.exe"),
)


class CaptureError(RuntimeError):
    """Raised when interface resolution or packet capture control fails."""


@dataclass
class CaptureHandle:
    """Live packet-capture subprocess handle and PID-file metadata."""

    process: subprocess.Popen[bytes]
    pcap_path: Path
    pid_file: Path
    uses_sudo: bool
    timed_duration_s: int | None = None


def find_dumpcap_binary() -> Path:
    """Locate dumpcap.exe on Windows via PATH or standard Wireshark installation paths."""
    found: str | None = shutil.which("dumpcap") or shutil.which("dumpcap.exe")
    if found is not None:
        return Path(found)
    for candidate in WINDOWS_DUMPCAP_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise CaptureError("dumpcap.exe not found in PATH or C:\\Program Files\\Wireshark\\.")


def resolve_active_interface() -> ActiveInterface:
    """Resolve the active default-route physical interface and local IPs."""
    if sys.platform.startswith("win"):
        return _resolve_windows_interface()
    return _resolve_linux_interface()


def _parse_linux_addr_json(iface_name: str, payload: str) -> ActiveInterface:
    """Parse ``ip -j addr show dev <iface>`` JSON into an ActiveInterface."""
    data: Any = json.loads(payload)
    local_ips: set[str] = set()
    broadcasts: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            for addr_info in entry.get("addr_info", []):
                local_raw: Any = addr_info.get("local")
                if isinstance(local_raw, str) and local_raw:
                    try:
                        local_ips.add(normalize_ip(local_raw))
                    except ValueError:
                        pass
                bcast_raw: Any = addr_info.get("broadcast")
                if isinstance(bcast_raw, str) and bcast_raw:
                    try:
                        broadcasts.add(normalize_ip(bcast_raw))
                    except ValueError:
                        pass
    if not local_ips:
        raise CaptureError(f"No IP addresses found on active interface {iface_name!r}.")
    return ActiveInterface(
        name=iface_name,
        local_ips=frozenset(local_ips),
        subnet_broadcasts=frozenset(broadcasts),
    )


def _resolve_linux_interface() -> ActiveInterface:
    """Resolve active Linux interface via ``ip route show default`` and ``ip -j addr``."""
    route_proc = subprocess.run(
        ["ip", "route", "show", "default"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    iface_name: str | None = None
    for line in route_proc.stdout.splitlines():
        tokens: list[str] = line.split()
        if "dev" in tokens:
            idx: int = tokens.index("dev")
            if idx + 1 < len(tokens):
                iface_name = tokens[idx + 1]
                break
    if iface_name is None:
        raise CaptureError("Could not determine default-route network interface on Linux.")

    addr_proc = subprocess.run(
        ["ip", "-j", "addr", "show", "dev", iface_name],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return _parse_linux_addr_json(iface_name, addr_proc.stdout)


def _parse_windows_interface_json(payload: str) -> ActiveInterface:
    """Parse Windows PowerShell active-adapter JSON including IPv4 subnet broadcasts."""
    parsed: Any = json.loads(payload)
    if not isinstance(parsed, dict):
        raise CaptureError("Unexpected JSON shape when resolving Windows active interface.")
    name: str = str(parsed["name"])
    guid: str = str(parsed["guid"])
    raw_ips: Any = parsed.get("ips", [])
    entries: list[Any] = raw_ips if isinstance(raw_ips, list) else [raw_ips]

    local_ips: set[str] = set()
    broadcasts: set[str] = set()
    for item in entries:
        if isinstance(item, dict):
            ip_raw: str = str(item.get("ip") or "").strip()
            prefix_raw: Any = item.get("prefix")
        else:
            ip_raw = str(item or "").strip()
            prefix_raw = None
        if not ip_raw:
            continue
        try:
            norm_ip: str = normalize_ip(ip_raw)
        except ValueError:
            continue
        local_ips.add(norm_ip)
        if prefix_raw is not None and ":" not in norm_ip:
            try:
                net = ipaddress.IPv4Interface(f"{norm_ip}/{int(prefix_raw)}").network
                broadcasts.add(net.broadcast_address.compressed)
            except (TypeError, ValueError):
                pass

    if not local_ips:
        raise CaptureError(f"No local IP addresses resolved for Windows adapter {name!r}.")
    return ActiveInterface(
        name=name,
        local_ips=frozenset(local_ips),
        subnet_broadcasts=frozenset(broadcasts),
        interface_guid=guid,
        npcap_device=rf"\Device\NPF_{guid}",
    )


def _resolve_windows_interface() -> ActiveInterface:
    """Resolve active Windows physical interface by lowest (RouteMetric + InterfaceMetric)."""
    ps_script: str = (
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "ForEach-Object { $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; "
        "if ($a -and $a.Status -eq 'Up') { [PSCustomObject]@{ "
        "Metric = ($_.RouteMetric + $_.InterfaceMetric); Name = $a.Name; "
        "Guid = $a.InterfaceGuid; Index = $a.InterfaceIndex } } } | "
        "Sort-Object Metric | Select-Object -First 1; "
        "if (-not $r) { exit 1 }; "
        "$ips = @(Get-NetIPAddress -InterfaceIndex $r.Index -ErrorAction SilentlyContinue | "
        "Where-Object { $_.AddressFamily -in @('IPv4','IPv6') } | "
        "ForEach-Object { [ordered]@{ ip = $_.IPAddress; prefix = $_.PrefixLength } }); "
        "[ordered]@{ name = $r.Name; guid = $r.Guid; ips = $ips } | ConvertTo-Json -Depth 4 -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return _parse_windows_interface_json(proc.stdout)


def build_capture_cmd(
    iface: ActiveInterface,
    pcap_path: Path,
    duration_s: int | None = None,
    *,
    platform_name: str | None = None,
    dumpcap_bin: Path | None = None,
    linux_user: str | None = None,
) -> list[str]:
    """Build exact Linux ``sudo tcpdump -Z`` or Windows ``dumpcap.exe`` command."""
    plat: str = (platform_name or sys.platform).lower()
    if plat.startswith("win"):
        exe: Path = dumpcap_bin or find_dumpcap_binary()
        device: str = iface.npcap_device or iface.name
        cmd: list[str] = [
            str(exe),
            "-i",
            device,
            "-s",
            "0",
            "-f",
            UNIVERSAL_BPF,
            "-w",
            str(pcap_path),
        ]
        if duration_s is not None and duration_s > 0:
            cmd.extend(["-a", f"duration:{duration_s}"])
        return cmd

    user: str = linux_user or getpass.getuser()
    return [
        "sudo",
        "-n",
        "tcpdump",
        "-i",
        iface.name,
        "-Z",
        user,
        "-s",
        "0",
        "-w",
        str(pcap_path),
        UNIVERSAL_BPF,
    ]


def start_packet_capture(
    iface: ActiveInterface,
    pcap_path: Path,
    duration_s: int | None = None,
    *,
    home_dir: Path = DEFAULT_HOME_DIR,
    dumpcap_bin: Path | None = None,
) -> CaptureHandle:
    """Start packet capture process and record its PID in active_capture.pid."""
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    home_dir.mkdir(parents=True, exist_ok=True)
    pid_file: Path = home_dir / "active_capture.pid"

    is_win: bool = sys.platform.startswith("win")
    cmd: list[str] = build_capture_cmd(
        iface,
        pcap_path,
        duration_s=duration_s,
        dumpcap_bin=dumpcap_bin,
    )
    creationflags: int = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if is_win else 0
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
    )
    pid_file.write_text(f"{proc.pid}\n", encoding="utf-8")

    # Wait briefly to confirm capture started cleanly rather than exiting immediately on error
    time.sleep(0.8)
    if proc.poll() is not None and (proc.returncode != 0 or duration_s is None):
        err_bytes: bytes = proc.stderr.read() if proc.stderr is not None else b""
        pid_file.unlink(missing_ok=True)
        raise CaptureError(
            f"Packet capture exited prematurely (rc={proc.returncode}): "
            f"{err_bytes.decode('utf-8', errors='replace').strip()}"
        )

    return CaptureHandle(
        process=proc,
        pcap_path=pcap_path,
        pid_file=pid_file,
        uses_sudo=not is_win,
        timed_duration_s=duration_s,
    )


def _find_linux_descendant_pids(root_pid: int) -> list[int]:
    """Return descendant PIDs of ``root_pid`` ordered deepest-first using /proc."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []

    children_by_ppid: dict[int, list[int]] = {}
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid: int = int(entry.name)
        try:
            stat_text: str = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rparen: int = stat_text.rfind(")")
        if rparen == -1:
            continue
        fields: list[str] = stat_text[rparen + 2 :].split()
        if len(fields) < 2:
            continue
        try:
            ppid: int = int(fields[1])
        except ValueError:
            continue
        children_by_ppid.setdefault(ppid, []).append(pid)

    ordered: list[int] = []

    def _walk(cur: int) -> None:
        for child in children_by_ppid.get(cur, []):
            _walk(child)
            ordered.append(child)

    _walk(root_pid)
    return ordered


def signal_linux_pid_tree(root_pid: int, sig: int, sig_name: str, uses_sudo: bool) -> bool:
    """Send signal deepest-first to descendant PIDs (then root_pid), using sudo -n on EPERM."""
    targets: list[int] = _find_linux_descendant_pids(root_pid)
    targets.append(root_pid)
    signaled_any: bool = False
    for pid in targets:
        try:
            os.kill(pid, sig)
            signaled_any = True
        except PermissionError:
            if uses_sudo:
                res = subprocess.run(
                    ["sudo", "-n", "kill", f"-{sig_name}", str(pid)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                )
                if res.returncode == 0:
                    signaled_any = True
        except OSError:
            continue
    return signaled_any


def stop_packet_capture(handle: CaptureHandle) -> Path:
    """Cleanly flush and terminate packet capture, removing active_capture.pid."""
    proc: subprocess.Popen[bytes] = handle.process
    try:
        if proc.poll() is None:
            if sys.platform.startswith("win"):
                ctrl_break: int = getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM)
                try:
                    proc.send_signal(ctrl_break)
                except OSError:
                    proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            else:
                signal_linux_pid_tree(proc.pid, signal.SIGINT, "INT", handle.uses_sudo)
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    signal_linux_pid_tree(proc.pid, signal.SIGTERM, "TERM", handle.uses_sudo)
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        signal_linux_pid_tree(proc.pid, signal.SIGKILL, "KILL", handle.uses_sudo)
                        proc.wait(timeout=2.0)
    finally:
        handle.pid_file.unlink(missing_ok=True)

    return handle.pcap_path
