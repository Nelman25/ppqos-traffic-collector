"""Isolated browser profile managers (Firefox for primary apps, Chrome/Chromium for Messenger)."""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Final

logger: Final[logging.Logger] = logging.getLogger(__name__)

CHROME_PROC_HINTS: Final[tuple[str, ...]] = ("chrome", "chromium")
FIREFOX_PROC_HINTS: Final[tuple[str, ...]] = ("firefox",)


def _js_escape_path(path: Path) -> str:
    """Escape a filesystem path for inclusion in a Firefox user.js string literal."""
    return str(path.resolve()).replace("\\", "\\\\").replace('"', '\\"')


def render_firefox_user_js(downloads_dir: Path) -> str:
    """Render the exact Spec 01 §5 Firefox collector profile user.js contents."""
    escaped_dl: str = _js_escape_path(downloads_dir)
    return (
        "// Disable ECH strictly in this lab profile (both TLS & HTTP/3) so SNI stays readable alongside SSLKEYLOGFILE\n"
        'user_pref("network.dns.echconfig.enabled", false);\n'
        'user_pref("network.dns.http3_echconfig.enabled", false);\n\n'
        "// Enable Widevine EME DRM (required for Netflix Web & Spotify Web) and allow autoplay for automated batches\n"
        'user_pref("media.eme.enabled", true);\n'
        'user_pref("media.gmp-widevinecdm.enabled", true);\n'
        'user_pref("media.autoplay.default", 0);\n\n'
        "// Redirect downloads to collector temp dir so ~/Downloads stays clean and auto-deletes after capture\n"
        'user_pref("browser.download.folderList", 2);\n'
        f'user_pref("browser.download.dir", "{escaped_dl}");\n'
        'user_pref("browser.download.useDownloadDir", true);\n'
        'user_pref("browser.download.always_ask_before_handling_new_types", false);\n'
        'user_pref("browser.download.manager.quitBehavior", 2);\n\n'
        "// Minimize background telemetry/prefetch noise\n"
        'user_pref("network.prefetch-next", false);\n'
        'user_pref("network.dns.disablePrefetch", true);\n'
        'user_pref("toolkit.telemetry.enabled", false);\n'
        'user_pref("datareporting.healthreport.uploadEnabled", false);\n'
        'user_pref("browser.newtabpage.activity-stream.feeds.telemetry", false);\n'
        'user_pref("browser.shell.checkDefaultBrowser", false);\n\n'
        "// Prevent crash/session-restore and Safe Mode prompts across consecutive capture runs\n"
        'user_pref("browser.sessionstore.resume_from_crash", false);\n'
        'user_pref("browser.sessionstore.max_resumed_crashes", 0);\n'
        'user_pref("toolkit.startup.max_resumed_crashes", -1);\n'
        'user_pref("toolkit.startup.recent_crashes", 0);\n'
    )


def ensure_firefox_profile(profile_dir: Path, downloads_dir: Path) -> Path:
    """Create the isolated Firefox profile and downloads_tmp directory, writing user.js."""
    profile_dir.mkdir(parents=True, exist_ok=True)
    downloads_dir.mkdir(parents=True, exist_ok=True)
    user_js_path: Path = profile_dir / "user.js"
    user_js_path.write_text(render_firefox_user_js(downloads_dir), encoding="utf-8")
    return profile_dir


def ensure_chrome_profile(profile_dir: Path, downloads_dir: Path) -> Path:
    """Create isolated Chrome/Chromium user-data-dir and route downloads to downloads_dir."""
    default_dir: Path = profile_dir / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)
    downloads_dir.mkdir(parents=True, exist_ok=True)

    prefs_path: Path = default_dir / "Preferences"
    prefs: dict[str, Any] = {}
    if prefs_path.is_file():
        try:
            loaded: Any = json.loads(prefs_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prefs = loaded
        except (OSError, json.JSONDecodeError):
            prefs = {}

    dl_section: Any = prefs.get("download")
    dl_dict: dict[str, Any] = dict(dl_section) if isinstance(dl_section, dict) else {}
    dl_dict["default_directory"] = str(downloads_dir.resolve())
    dl_dict["prompt_for_download"] = False
    prefs["download"] = dl_dict

    prefs_path.write_text(json.dumps(prefs, indent=2) + "\n", encoding="utf-8")
    return profile_dir


def _find_windows_browser_pids(
    needle: str,
    needle_alt: str,
    proc_hints: tuple[str, ...],
) -> list[int]:
    """Return Windows collector browser PIDs matching ``needle`` via CIM query."""
    like_clauses: str = " OR ".join(f"Name LIKE '{hint}%'" for hint in proc_hints)
    ps_cmd: str = (
        f'Get-CimInstance Win32_Process -Filter "{like_clauses}" | '
        "Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return _parse_windows_browser_pids_json(proc.stdout, needle, needle_alt)


def _parse_windows_browser_pids_json(
    stdout: str,
    needle: str,
    needle_alt: str,
) -> list[int]:
    """Parse ``Win32_Process`` JSON (single object or array) into matching PIDs."""
    if not stdout.strip():
        return []
    try:
        parsed: Any = json.loads(stdout)
    except json.JSONDecodeError:
        return []
    items: list[Any] = parsed if isinstance(parsed, list) else [parsed]
    pids: list[int] = []
    needle_low: str = needle.lower()
    needle_alt_low: str = needle_alt.lower()
    for item in items:
        if not isinstance(item, dict):
            continue
        cmdline: str = str(item.get("CommandLine") or "").lower()
        if needle_low in cmdline or needle_alt_low in cmdline:
            pid_val: Any = item.get("ProcessId")
            if isinstance(pid_val, int):
                pids.append(pid_val)
    return pids


def _find_linux_browser_pids(
    needle: str,
    needle_alt: str,
    proc_hints: tuple[str, ...],
) -> list[int]:
    """Return Linux collector browser PIDs matching ``needle`` via /proc."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    pids: list[int] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw_cmd: bytes = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        cmdline_str: str = raw_cmd.decode("utf-8", errors="ignore").replace("\x00", " ")
        lowered: str = cmdline_str.lower()
        if any(h in lowered for h in proc_hints) and (
            needle in cmdline_str or needle_alt in cmdline_str
        ):
            pids.append(int(entry.name))
    return pids


def _find_collector_browser_pids(
    profile_dir: Path,
    proc_hints: tuple[str, ...] = FIREFOX_PROC_HINTS,
) -> list[int]:
    """Return PIDs of collector browser processes launched specifically with ``profile_dir``."""
    needle: str = str(profile_dir.resolve())
    needle_alt: str = str(profile_dir)
    if sys.platform.startswith("win"):
        return _find_windows_browser_pids(needle, needle_alt, proc_hints)
    return _find_linux_browser_pids(needle, needle_alt, proc_hints)


def reap_process(proc: subprocess.Popen[bytes] | None, timeout_s: float = 3.0) -> None:
    """Best-effort reap of a terminated browser Popen handle to avoid Linux zombies."""
    if proc is None:
        return
    try:
        proc.wait(timeout=timeout_s)
    except (subprocess.TimeoutExpired, OSError):
        pass


def terminate_collector_browser(
    profile_dir: Path,
    browser: str = "firefox",
    timeout_s: float = 8.0,
) -> None:
    """Terminate ONLY collector browser PIDs matching profile_dir and wait until 0 remain."""
    hints: tuple[str, ...] = CHROME_PROC_HINTS if browser == "chrome" else FIREFOX_PROC_HINTS
    pids: list[int] = _find_collector_browser_pids(profile_dir, hints)
    if not pids:
        return

    for pid in pids:
        try:
            if sys.platform.startswith("win"):
                subprocess.run(["taskkill", "/PID", str(pid), "/T"], capture_output=True, check=False)
            else:
                os.kill(pid, signal.SIGTERM)
        except OSError:
            continue

    deadline: float = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _find_collector_browser_pids(profile_dir, hints):
            return
        time.sleep(0.25)

    for pid in _find_collector_browser_pids(profile_dir, hints):
        try:
            if sys.platform.startswith("win"):
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False
                )
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            continue

    kill_deadline: float = time.monotonic() + 3.0
    while time.monotonic() < kill_deadline and _find_collector_browser_pids(profile_dir, hints):
        time.sleep(0.2)


def terminate_collector_firefox(profile_dir: Path, timeout_s: float = 8.0) -> None:
    """Terminate ONLY collector Firefox PIDs matching profile_dir."""
    terminate_collector_browser(profile_dir, browser="firefox", timeout_s=timeout_s)


def _clear_firefox_ephemeral_state(profile_dir: Path) -> None:
    """Clear stale Firefox download-queue, sessionstore, and startup-crash counters."""
    if not profile_dir.is_dir():
        return
    targets: list[Path] = [
        profile_dir / "downloads.json",
        profile_dir / "sessionstore.jsonlz4",
        profile_dir / "sessionstore-backups",
        *profile_dir.glob("downloads.json.*"),
    ]
    for target in targets:
        try:
            if target.is_dir():
                shutil.rmtree(target)
            elif target.is_file():
                target.unlink()
        except OSError:
            continue

    prefs_path: Path = profile_dir / "prefs.js"
    if prefs_path.is_file():
        try:
            orig_lines: list[str] = prefs_path.read_text(encoding="utf-8", errors="replace").splitlines()
            filtered: list[str] = [
                line for line in orig_lines if "toolkit.startup.recent_crashes" not in line
            ]
            if len(filtered) != len(orig_lines):
                prefs_path.write_text("\n".join(filtered) + "\n", encoding="utf-8")
        except OSError:
            pass


def launch_firefox_warmup(
    firefox_bin: Path,
    profile_dir: Path,
    sslkeylog_path: Path,
    warmup_s: int = 15,
) -> subprocess.Popen[bytes]:
    """Launch isolated Firefox to about:blank with SSLKEYLOGFILE and wait warmup_s."""
    terminate_collector_firefox(profile_dir)
    _clear_firefox_ephemeral_state(profile_dir)
    sslkeylog_path.parent.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = dict(os.environ)
    env["SSLKEYLOGFILE"] = str(sslkeylog_path)

    cmd: list[str] = [
        str(firefox_bin),
        "--no-remote",
        "--profile",
        str(profile_dir),
        "about:blank",
    ]
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=not sys.platform.startswith("win"),
    )
    if warmup_s > 0:
        logger.info("Waiting %ds for Firefox about:blank warmup...", warmup_s)
        time.sleep(warmup_s)
    return proc


def open_url_in_collector_firefox(
    firefox_bin: Path,
    profile_dir: Path,
    url: str,
) -> None:
    """Open a target URL inside the already-running isolated collector Firefox instance."""
    cmd: list[str] = [
        str(firefox_bin),
        "--profile",
        str(profile_dir),
        "--new-tab",
        url,
    ]
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=not sys.platform.startswith("win"),
    )
    reap_process(proc, timeout_s=2.0)


def launch_chrome_warmup(
    chrome_bin: Path,
    profile_dir: Path,
    sslkeylog_path: Path,
    warmup_s: int = 10,
) -> subprocess.Popen[bytes]:
    """Launch isolated Chrome/Chromium to about:blank with SSLKEYLOGFILE and wait warmup_s."""
    terminate_collector_browser(profile_dir, browser="chrome")
    sslkeylog_path.parent.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = dict(os.environ)
    env["SSLKEYLOGFILE"] = str(sslkeylog_path)

    cmd: list[str] = [
        str(chrome_bin),
        f"--user-data-dir={profile_dir.resolve()}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--ssl-key-log-file={sslkeylog_path}",
        "about:blank",
    ]
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=not sys.platform.startswith("win"),
    )
    if warmup_s > 0:
        logger.info("Waiting %ds for Chrome/Chromium about:blank warmup...", warmup_s)
        time.sleep(warmup_s)
    return proc


def open_urls_in_collector_chrome(
    chrome_bin: Path,
    profile_dir: Path,
    urls: list[str],
) -> None:
    """Open one or more tabs inside the already-running isolated collector Chrome instance."""
    if not urls:
        return
    cmd: list[str] = [
        str(chrome_bin),
        f"--user-data-dir={profile_dir.resolve()}",
        *urls,
    ]
    proc: subprocess.Popen[bytes] = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=not sys.platform.startswith("win"),
    )
    reap_process(proc, timeout_s=2.0)
