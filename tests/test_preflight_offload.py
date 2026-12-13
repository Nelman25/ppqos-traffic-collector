"""Acceptance tests for pre-flight guardrails, TCP+UDP offload checks, and Hygiene Sweeper."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from collector.browser import (
    _clear_firefox_ephemeral_state,
    _parse_windows_browser_pids_json,
    ensure_chrome_profile,
    ensure_firefox_profile,
    reap_process,
    render_firefox_user_js,
    terminate_collector_browser,
)
from collector.capture import (
    UNIVERSAL_BPF,
    CaptureError,
    CaptureHandle,
    _parse_linux_addr_json,
    _parse_windows_interface_json,
    build_capture_cmd,
    start_packet_capture,
    stop_packet_capture,
)
from collector.oracle import PUBLIC_BULK_EXTENSIONS
from collector.preflight import (
    TROUBLESHOOTING_GUIDE_REF,
    OffloadBlockedError,
    PreflightError,
    _build_windows_disable_ps,
    _build_windows_elevated_ps_cmd,
    _build_windows_restore_ps,
    _find_linux_tool,
    _ps_single_quote,
    _terminate_orphan_pid,
    acquire_collector_lock,
    assert_not_root_on_linux,
    build_ethtool_disable_args,
    disable_and_verify_offloads,
    is_collector_running,
    load_or_require_idle_baseline,
    locate_chrome_binary,
    match_vpn_adapter_names,
    offload_state_enabled_flags,
    parse_ethtool_offloads,
    parse_tshark_version_output,
    parse_windows_offloads_json,
    release_collector_lock,
    restore_nic_offloads,
    run_startup_hygiene_sweeper,
    save_idle_baseline,
    verify_linux_sudo,
    verify_required_tools,
)
from collector.presets import (
    PUBLIC_DOWNLOAD_URLS,
    find_webrtc_dump,
    select_batch_urls,
    wait_for_download_completion,
)
from collector.schemas import ActiveInterface, AppPreset, OffloadState
from collector.status import DEFAULT_EXPORTS_ROOT


def test_linux_root_euid_0_is_hard_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("collector.preflight.sys.platform", "linux")
    monkeypatch.setattr("collector.preflight.os.geteuid", lambda: 0)
    with pytest.raises(PreflightError, match="root"):
        assert_not_root_on_linux()

    monkeypatch.setattr("collector.preflight.os.geteuid", lambda: 1000)
    assert_not_root_on_linux()


def test_vpn_adapter_blocker_matches_linux_and_windows_tunnels() -> None:
    linux_hits = match_vpn_adapter_names(["lo", "wlan0", "wg0", "tailscale0", "tun0"], "linux")
    assert set(linux_hits) == {"wg0", "tailscale0", "tun0"}

    win_hits = match_vpn_adapter_names(
        [
            "Wi-Fi | Intel Wi-Fi 6E AX211",
            "CloudflareWARP | Cloudflare WARP Virtual Adapter",
            "WG | Wintun Userspace Tunnel",
        ],
        "win32",
    )
    assert len(win_hits) == 2
    assert any("CloudflareWARP" in h for h in win_hits)
    assert any("Wintun" in h for h in win_hits)


def test_windows_ethernet_unsupported_rsc_passes_and_uso_enabled_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Ethernet NIC where RSC is unsupported, and all other offloads are Disabled -> clean!
    eth_json: str = json.dumps(
        {
            "lso_v2_ipv4": "Disabled",
            "lso_v2_ipv6": "Disabled",
            "rsc_ipv4": "Unsupported",
            "rsc_ipv6": "Unsupported",
            "uso_ipv4": "Disabled",
            "uso_ipv6": "Disabled",
            "uro": "Unsupported",
        }
    )
    eth_state: OffloadState = parse_windows_offloads_json("Ethernet", eth_json)
    assert offload_state_enabled_flags(eth_state) == []

    # Windows 11 Wi-Fi where *USOIPv4 stays Enabled even after disable attempt -> OffloadBlockedError!
    stubborn_json: str = json.dumps(
        {
            "lso_v2_ipv4": "Disabled",
            "lso_v2_ipv6": "Disabled",
            "rsc_ipv4": "Disabled",
            "rsc_ipv6": "Disabled",
            "uso_ipv4": "Enabled",
            "uso_ipv6": "Disabled",
            "uro": "Disabled",
        }
    )
    stubborn_state: OffloadState = parse_windows_offloads_json("Wi-Fi", stubborn_json)
    monkeypatch.setattr("collector.preflight.sys.platform", "win32")
    monkeypatch.setattr("collector.preflight._run_windows_elevated_ps", lambda _body: None)
    monkeypatch.setattr("collector.preflight.inspect_nic_offloads", lambda _iface: stubborn_state)

    with pytest.raises(OffloadBlockedError) as exc_info:
        disable_and_verify_offloads("Wi-Fi", stubborn_state)
    assert "uso_ipv4" in str(exc_info.value)
    assert TROUBLESHOOTING_GUIDE_REF in str(exc_info.value)


def test_linux_ethtool_skips_fixed_lro_flag() -> None:
    ethtool_out: str = (
        "Features for wlan0:\n"
        "tcp-segmentation-offload: off\n"
        "generic-segmentation-offload: on\n"
        "generic-receive-offload: on\n"
        "large-receive-offload: off [fixed]\n"
    )
    state: OffloadState = parse_ethtool_offloads("wlan0", ethtool_out)
    assert "large-receive-offload" in state.fixed_flags
    cmd: list[str] = build_ethtool_disable_args("wlan0", state)
    assert cmd == ["sudo", "ethtool", "-K", "wlan0", "gso", "off", "gro", "off"]
    assert "lro" not in cmd


def test_startup_hygiene_sweeper_cleans_orphans_and_restores_dirty_offloads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging_orphan: Path = tmp_path / "staging" / "contrib_04_youtube_20261208_dead"
    staging_orphan.mkdir(parents=True)
    (staging_orphan / "traffic.pcap").write_bytes(b"raw")
    dl_dir: Path = tmp_path / "downloads_tmp"
    dl_dir.mkdir(parents=True)
    leftover_dl: Path = dl_dir / "temp.tar.gz"
    leftover_dl.write_bytes(b"dl")

    (tmp_path / "active_capture.pid").write_text("999999\n", encoding="utf-8")
    dirty_marker: Path = tmp_path / "offload_dirty.json"
    dirty_marker.write_text(
        json.dumps({"adapter_name": "wlan0", "flags": {"generic-receive-offload": "on"}, "fixed_flags": []}),
        encoding="utf-8",
    )

    restored_calls: list[str] = []

    def _fake_restore(iface: str, _state: OffloadState, dirty_marker_path: Path | None = None) -> None:
        restored_calls.append(iface)
        if dirty_marker_path is not None:
            dirty_marker_path.unlink(missing_ok=True)

    monkeypatch.setattr("collector.preflight._terminate_orphan_pid", lambda _pid: True)
    monkeypatch.setattr("collector.preflight.restore_nic_offloads", _fake_restore)

    report = run_startup_hygiene_sweeper(tmp_path)
    assert report.killed_pids == (999999,)
    assert staging_orphan in report.removed_staging_dirs
    assert leftover_dl in report.removed_download_files
    assert report.restored_dirty_offloads is True
    assert restored_calls == ["wlan0"]
    assert not staging_orphan.exists()
    assert not leftover_dl.exists()
    assert not (tmp_path / "active_capture.pid").exists()
    assert not dirty_marker.exists()


def test_tshark_version_browser_user_js_capture_cmds_and_presets(tmp_path: Path) -> None:
    assert parse_tshark_version_output("TShark (Wireshark) 4.7.1.") == (4, 7, 1)

    dl_dir: Path = tmp_path / "downloads_tmp"
    profile_dir: Path = tmp_path / "firefox_profile"
    ensure_firefox_profile(profile_dir, dl_dir)
    user_js: str = (profile_dir / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("network.dns.http3_echconfig.enabled", false);' in user_js
    assert 'user_pref("media.gmp-widevinecdm.enabled", true);' in user_js
    assert render_firefox_user_js(dl_dir) == user_js

    iface_linux = ActiveInterface(name="wlan0", local_ips=frozenset({"192.168.1.50"}))
    linux_cmd = build_capture_cmd(
        iface_linux, tmp_path / "traffic.pcap", platform_name="linux", linux_user="alex"
    )
    assert linux_cmd[:6] == ["sudo", "-n", "tcpdump", "-i", "wlan0", "-Z"]
    assert linux_cmd[-1] == UNIVERSAL_BPF

    iface_win = ActiveInterface(
        name="Wi-Fi",
        local_ips=frozenset({"192.168.1.50"}),
        npcap_device=r"\Device\NPF_{1234}",
    )
    win_cmd = build_capture_cmd(
        iface_win,
        tmp_path / "traffic.pcap",
        duration_s=60,
        platform_name="win32",
        dumpcap_bin=Path(r"C:\Program Files\Wireshark\dumpcap.exe"),
    )
    assert "dumpcap.exe" in win_cmd[0]
    assert "-a" in win_cmd and "duration:60" in win_cmd

    batch1: list[str] = select_batch_urls(AppPreset.PUBLIC_DOWNLOADS, 0, count=2)
    batch2: list[str] = select_batch_urls(AppPreset.PUBLIC_DOWNLOADS, 1, count=2)
    assert len(batch1) == 2 and batch1 != batch2
    for dl_url in PUBLIC_DOWNLOAD_URLS:
        lower_u: str = dl_url.lower()
        assert lower_u.startswith("https://")
        assert "speed.cloudflare.com" not in lower_u
        assert "python.org" not in lower_u
        assert "files.pythonhosted.org" not in lower_u
        assert "dl-cdn.alpinelinux.org" not in lower_u
        assert not lower_u.endswith(".exe")
        path_no_qs: str = lower_u.split("?", 1)[0]
        assert any(path_no_qs.endswith(ext) for ext in PUBLIC_BULK_EXTENSIONS)
    user_js_out: str = render_firefox_user_js(dl_dir)
    assert 'user_pref("browser.sessionstore.resume_from_crash", false);' in user_js_out
    assert 'user_pref("browser.download.manager.quitBehavior", 2);' in user_js_out
    assert 'user_pref("toolkit.startup.max_resumed_crashes", -1);' in user_js_out
    assert 'user_pref("toolkit.startup.recent_crashes", 0);' in user_js_out

    # Clearing ephemeral Firefox state removes zombie download/session queues & crash counter
    (profile_dir / "downloads.json").write_text('{"list":[]}', encoding="utf-8")
    (profile_dir / "downloads.json.corrupt").write_text("bad", encoding="utf-8")
    (profile_dir / "sessionstore.jsonlz4").write_bytes(b"mozLz40")
    (profile_dir / "sessionstore-backups").mkdir(exist_ok=True)
    (profile_dir / "sessionstore-backups" / "recovery.jsonlz4").write_bytes(b"mozLz40")
    (profile_dir / "cookies.sqlite").write_bytes(b"sqlite")
    (profile_dir / "prefs.js").write_text(
        'user_pref("keep.me", true);\nuser_pref("toolkit.startup.recent_crashes", 3);\n',
        encoding="utf-8",
    )
    _clear_firefox_ephemeral_state(profile_dir)
    assert not (profile_dir / "downloads.json").exists()
    assert not (profile_dir / "downloads.json.corrupt").exists()
    assert not (profile_dir / "sessionstore.jsonlz4").exists()
    assert not (profile_dir / "sessionstore-backups").exists()
    assert (profile_dir / "cookies.sqlite").is_file()
    assert (profile_dir / "user.js").is_file()
    prefs_after: str = (profile_dir / "prefs.js").read_text(encoding="utf-8")
    assert 'user_pref("keep.me", true);' in prefs_after
    assert "toolkit.startup.recent_crashes" not in prefs_after

    dump_file: Path = tmp_path / "About_WebRTC_dump.HTML"
    dump_file.write_text("<html></html>", encoding="utf-8")
    assert find_webrtc_dump(tmp_path) == dump_file

    chrome_profile: Path = tmp_path / "chrome_profile"
    ensure_chrome_profile(chrome_profile, dl_dir)
    prefs = json.loads((chrome_profile / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs["download"]["prompt_for_download"] is False
    chrome_dump: Path = dl_dir / "webrtc_internals_dump.txt"
    chrome_dump.write_text('{"PeerConnections": {}}', encoding="utf-8")
    assert find_webrtc_dump(tmp_path, downloads_dir=dl_dir, browser="chrome") == chrome_dump

    # Modern Chromium writes gzipped webrtc_internals_dump (1).gz and stale files are skipped via min_mtime
    old_ts: float = time.time() - 120.0
    os.utime(chrome_dump, (old_ts, old_ts))
    assert find_webrtc_dump(tmp_path, downloads_dir=dl_dir, browser="chrome", min_mtime=time.time() - 5.0) is None
    chrome_gz: Path = dl_dir / "webrtc_internals_dump (1).gz"
    chrome_gz.write_bytes(b"\x1f\x8b\x08\x00dummy")
    assert find_webrtc_dump(tmp_path, downloads_dir=dl_dir, browser="chrome", min_mtime=time.time() - 5.0) == chrome_gz


def test_verify_linux_sudo_and_required_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def _fake_sudo_ok(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        return subprocess.CompletedProcess(args=cmd, returncode=0)

    monkeypatch.setattr("collector.preflight.subprocess.run", _fake_sudo_ok)
    verify_linux_sudo(platform_name="linux")
    assert calls == [["sudo", "-v"]]

    # Non-Linux is a no-op
    calls.clear()
    verify_linux_sudo(platform_name="win32")
    assert calls == []

    # Failed sudo -v raises PreflightError
    def _fake_sudo_fail(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args=cmd, returncode=1)

    monkeypatch.setattr("collector.preflight.subprocess.run", _fake_sudo_fail)
    with pytest.raises(PreflightError, match="sudo -v"):
        verify_linux_sudo(platform_name="linux")

    # Linux required tools check
    fake_ff: Path = tmp_path / "firefox"
    fake_ff.write_text("#!/bin/sh\n", encoding="utf-8")

    monkeypatch.setattr("collector.preflight.shutil.which", lambda name: f"/usr/bin/{name}")
    verify_required_tools(fake_ff, platform_name="linux")

    monkeypatch.setattr("collector.preflight.LINUX_SBIN_DIRS", ())
    monkeypatch.setattr(
        "collector.preflight.shutil.which",
        lambda name: None if name == "tcpdump" else f"/usr/bin/{name}",
    )
    with pytest.raises(PreflightError, match="tcpdump"):
        verify_required_tools(fake_ff, platform_name="linux")

    # Windows dumpcap + npcap service Running vs Stopped
    monkeypatch.setattr("collector.preflight.shutil.which", lambda name: f"C:\\Wireshark\\{name}")
    monkeypatch.setattr(
        "collector.preflight.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Running\n"),
    )
    verify_required_tools(fake_ff, platform_name="win32")

    monkeypatch.setattr(
        "collector.preflight.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Stopped\n"),
    )
    with pytest.raises(PreflightError, match="Npcap"):
        verify_required_tools(fake_ff, platform_name="win32")


def test_timed_capture_fails_fast_on_nonzero_startup_exit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FailingProc:
        pid: int = 424242
        returncode: int = 1
        stderr: Any = type("_Err", (), {"read": staticmethod(lambda: b"sudo: a password is required\n")})()

        def poll(self) -> int:
            return 1

    monkeypatch.setattr("collector.capture.subprocess.Popen", lambda *_a, **_kw: _FailingProc())
    monkeypatch.setattr("collector.capture.time.sleep", lambda _s: None)

    iface = ActiveInterface(name="wlan0", local_ips=frozenset({"192.168.1.50"}))
    with pytest.raises(CaptureError, match="a password is required"):
        start_packet_capture(
            iface,
            tmp_path / "idle.pcap",
            duration_s=60,
            home_dir=tmp_path,
        )
    assert not (tmp_path / "active_capture.pid").exists()


def test_windows_ps_escaping_apostrophes_and_spaces_in_paths() -> None:
    assert _ps_single_quote("Juan's iPhone") == "'Juan''s iPhone'"
    cmd = _build_windows_elevated_ps_cmd(Path(r"C:\Users\Juan Dela Cruz\AppData\Local\Temp\o'1.ps1"))
    assert "-PassThru" in cmd[-1]
    assert "exit $p.ExitCode" in cmd[-1]
    assert "'\"C:\\Users\\Juan Dela Cruz\\AppData\\Local\\Temp\\o''1.ps1\"'" in cmd[-1]

    disable_ps = _build_windows_disable_ps("Juan's iPhone", ["lso_v2_ipv4", "uso_ipv4"])
    assert "$n = 'Juan''s iPhone'" in disable_ps
    assert "Disable-NetAdapterLso" in disable_ps
    assert "Uso|Uro" in disable_ps

    state = OffloadState(
        adapter_name="Juan's iPhone",
        flags={"lso_v2_ipv4": "Enabled", "rsc_ipv4": "Unsupported", "uso_ipv4": "Enabled"},
    )
    restore_ps = _build_windows_restore_ps("Juan's iPhone", state)
    assert restore_ps is not None
    assert "$n = 'Juan''s iPhone'" in restore_ps
    assert "Enable-NetAdapterLso -Name $n -IPv4" in restore_ps
    assert "*USOIPv4" in restore_ps
    assert "Enable-NetAdapterRsc" not in restore_ps


def test_collector_pid_lock_protects_live_capture_from_sweeper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging_live: Path = tmp_path / "staging" / "active_run"
    staging_live.mkdir(parents=True)
    (staging_live / "traffic.pcap").write_bytes(b"live")
    (tmp_path / "active_capture.pid").write_text("55555\n", encoding="utf-8")
    (tmp_path / "collector.pid").write_text("77777\n", encoding="utf-8")

    monkeypatch.setattr("collector.preflight.is_pid_running", lambda pid: pid == 77777)
    assert is_collector_running(tmp_path) is True

    # Running sweeper (e.g., via ppqos-status in Terminal 2) must NOT touch live staging or PID
    report = run_startup_hygiene_sweeper(tmp_path)
    assert report.killed_pids == ()
    assert report.removed_staging_dirs == ()
    assert (staging_live / "traffic.pcap").is_file()
    assert (tmp_path / "active_capture.pid").is_file()

    # Concurrent ppqos-collect is hard-blocked
    with pytest.raises(PreflightError, match="already running"):
        acquire_collector_lock(tmp_path)

    # Once PID dies, acquiring & releasing lock works cleanly
    monkeypatch.setattr("collector.preflight.is_pid_running", lambda _pid: False)
    lock_path = acquire_collector_lock(tmp_path)
    assert lock_path.read_text(encoding="utf-8").strip() == str(os.getpid())
    release_collector_lock(tmp_path)
    assert not lock_path.exists()


def test_linux_orphan_termination_restore_offloads_and_idle_baseline_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signaled: list[tuple[int, str, bool]] = []

    def _fake_sig(pid: int, _sig: int, name: str, uses_sudo: bool) -> bool:
        signaled.append((pid, name, uses_sudo))
        return True

    monkeypatch.setattr("collector.preflight.sys.platform", "linux")
    monkeypatch.setattr("collector.preflight.signal_linux_pid_tree", _fake_sig)
    assert _terminate_orphan_pid(12345) is True
    assert signaled == [(12345, "TERM", True)]

    ran_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        ran_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("collector.preflight.subprocess.run", _fake_run)
    dirty_marker = tmp_path / "offload_dirty.json"
    dirty_marker.write_text("{}", encoding="utf-8")
    restore_nic_offloads(
        "wlan0",
        OffloadState(
            adapter_name="wlan0",
            flags={"generic-receive-offload": "on", "large-receive-offload": "off"},
            fixed_flags=frozenset({"large-receive-offload"}),
        ),
        dirty_marker_path=dirty_marker,
    )
    assert ran_cmds == [["sudo", "ethtool", "-K", "wlan0", "gro", "on"]]
    assert not dirty_marker.exists()

    # Idle baseline cache hit, network mismatch, refresh=True, and corrupt JSON
    save_idle_baseline("home_01_pldt", "pldt_fiber", frozenset({"1.1.1.1", "fe80::1%12"}), home_dir=tmp_path)
    loaded = load_or_require_idle_baseline("home_01_pldt", "pldt_fiber", home_dir=tmp_path)
    assert loaded == frozenset({"1.1.1.1", "fe80::1"})
    assert load_or_require_idle_baseline("home_02_globe", "pldt_fiber", home_dir=tmp_path) is None
    assert load_or_require_idle_baseline("home_01_pldt", "pldt_fiber", home_dir=tmp_path, refresh=True) is None
    (tmp_path / "idle_baseline.json").write_text("{bad-json", encoding="utf-8")
    assert load_or_require_idle_baseline("home_01_pldt", "pldt_fiber", home_dir=tmp_path) is None


def test_capture_interface_parsing_and_stop_packet_capture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    linux_json = json.dumps(
        [
            {
                "ifname": "wlan0",
                "addr_info": [
                    {"local": "192.168.1.50", "broadcast": "192.168.1.255"},
                    {"local": "fe80::1234"},
                ],
            }
        ]
    )
    iface_lin = _parse_linux_addr_json("wlan0", linux_json)
    assert iface_lin.local_ips == frozenset({"192.168.1.50", "fe80::1234"})
    assert iface_lin.subnet_broadcasts == frozenset({"192.168.1.255"})

    win_json = json.dumps(
        {
            "name": "Wi-Fi",
            "guid": "{AAAA-BBBB}",
            "ips": [
                {"ip": "192.168.10.25", "prefix": 24},
                {"ip": "fe80::abcd%14", "prefix": 64},
            ],
        }
    )
    iface_win = _parse_windows_interface_json(win_json)
    assert iface_win.local_ips == frozenset({"192.168.10.25", "fe80::abcd"})
    assert iface_win.subnet_broadcasts == frozenset({"192.168.10.255"})
    assert iface_win.npcap_device == r"\Device\NPF_{AAAA-BBBB}"

    # stop_packet_capture Linux SIGINT timeout -> SIGTERM fallback + PID cleanup
    signals_sent: list[str] = []

    class _SlowProc:
        pid: int = 88888
        calls: int = 0

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired(cmd="tcpdump", timeout=5.0)
            return 0

    def _fake_cap_sig(_pid: int, _sig: int, name: str, _sudo: bool) -> bool:
        signals_sent.append(name)
        return True

    monkeypatch.setattr("collector.capture.sys.platform", "linux")
    monkeypatch.setattr("collector.capture.signal_linux_pid_tree", _fake_cap_sig)
    pid_file = tmp_path / "active_capture.pid"
    pid_file.write_text("88888\n", encoding="utf-8")
    handle = CaptureHandle(
        process=_SlowProc(),  # type: ignore[arg-type]
        pcap_path=tmp_path / "t.pcap",
        pid_file=pid_file,
        uses_sudo=True,
    )
    stop_packet_capture(handle)
    assert signals_sent == ["INT", "TERM"]
    assert not pid_file.exists()


def test_browser_pid_isolation_and_download_completion_watcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = tmp_path / "firefox_profile"
    single_obj = json.dumps({"ProcessId": 101, "CommandLine": f"firefox.exe --profile {profile}"})
    assert _parse_windows_browser_pids_json(single_obj, str(profile), str(profile)) == [101]

    multi_obj = json.dumps(
        [
            {"ProcessId": 101, "CommandLine": f"firefox.exe --profile {profile}"},
            {"ProcessId": 202, "CommandLine": "firefox.exe --profile C:\\Users\\personal\\default"},
        ]
    )
    assert _parse_windows_browser_pids_json(multi_obj, str(profile), str(profile)) == [101]

    killed: list[int] = []
    calls = {"n": 0}

    def _fake_find(_dir: Path, _hints: tuple[str, ...]) -> list[int]:
        calls["n"] += 1
        return [101] if calls["n"] == 1 else []

    monkeypatch.setattr("collector.browser.sys.platform", "linux")
    monkeypatch.setattr("collector.browser._find_collector_browser_pids", _fake_find)
    monkeypatch.setattr("collector.browser.os.kill", lambda pid, _sig: killed.append(pid))
    terminate_collector_browser(profile, browser="firefox", timeout_s=1.0)
    assert killed == [101]

    waited: list[float] = []
    fake_proc: Any = type("_P", (), {"wait": lambda _self, timeout=None: waited.append(float(timeout or 0))})()
    reap_process(fake_proc, timeout_s=1.5)
    assert waited == [1.5]

    # wait_for_download_completion: ignores before_files, .part active, < min_bytes; returns stable file
    dl_dir = tmp_path / "dl"
    dl_dir.mkdir()
    (dl_dir / "old.zip").write_bytes(b"x" * 2048)
    (dl_dir / "active.zip").write_bytes(b"x" * 2048)
    (dl_dir / "active.zip.part").write_bytes(b"x" * 1024)
    (dl_dir / "tiny.zip").write_bytes(b"x" * 100)
    assert (
        wait_for_download_completion(
            dl_dir, before_files={"old.zip"}, min_bytes=1024, timeout_s=0.05, poll_s=0.01
        )
        is None
    )
    (dl_dir / "active.zip.part").unlink()
    done = wait_for_download_completion(
        dl_dir, before_files={"old.zip"}, min_bytes=1024, timeout_s=0.5, poll_s=0.01
    )
    assert done == dl_dir / "active.zip"


def test_cross_machine_portability_exports_root_sbin_and_windows_localappdata_chrome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. DEFAULT_EXPORTS_ROOT stays anchored to cloned repo root even if CWD is elsewhere
    assert DEFAULT_EXPORTS_ROOT.is_absolute()
    assert DEFAULT_EXPORTS_ROOT.name == "exports"
    assert (DEFAULT_EXPORTS_ROOT.parent / "pyproject.toml").is_file()

    # 2. _find_linux_tool falls back to /usr/sbin when PATH omits sbin (Debian)
    fake_sbin = tmp_path / "usr_sbin"
    fake_sbin.mkdir()
    fake_ethtool = fake_sbin / "ethtool"
    fake_ethtool.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr("collector.preflight.shutil.which", lambda _name: None)
    monkeypatch.setattr("collector.preflight.LINUX_SBIN_DIRS", (fake_sbin,))
    assert _find_linux_tool("ethtool") == str(fake_ethtool)

    # 3. locate_chrome_binary discovers per-user %LOCALAPPDATA% Chrome on Windows
    fake_local = tmp_path / "LocalAppData"
    per_user_chrome = fake_local / "Google" / "Chrome" / "Application" / "chrome.exe"
    per_user_chrome.parent.mkdir(parents=True)
    per_user_chrome.write_bytes(b"MZ")
    monkeypatch.setenv("LOCALAPPDATA", str(fake_local))
    assert locate_chrome_binary(None, platform_name="win32") == per_user_chrome
