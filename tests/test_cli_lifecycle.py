"""Acceptance tests for ppqos-collect CLI run lifecycle, error cleanup, and batch cancel."""

from __future__ import annotations

from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from collector import cli
from collector.anonymizer import ExportError
from collector.capture import CaptureHandle
from collector.preflight import OffloadBlockedError
from collector.presets import PRESET_SPECS
from collector.schemas import (
    ActiveInterface,
    AppPreset,
    CallMode,
    ContributorProfile,
    InstallManifest,
    LinkType,
    NicOffloadSnapshot,
    OffloadState,
    OsName,
)


def _sample_manifest() -> InstallManifest:
    return InstallManifest(
        schema_version=2,
        os=OsName.LINUX,
        created_utc="2026-12-13T00:00:00Z",
        contributor_profile=ContributorProfile(
            contributor_alias="contrib_04",
            browser="firefox",
            browser_binary="/usr/bin/firefox",
            isp_tag="pldt_fiber",
            network_group_tag="home_04_pldt",
            link_type=LinkType.WIFI,
        ),
        components={},
        nic_offloads_original=NicOffloadSnapshot(adapter_name="wlan0", flags={}),
        drm_initialized=True,
    )


def _clean_offload(_iface: str) -> OffloadState:
    return OffloadState(adapter_name="wlan0", flags={"generic-receive-offload": "off"})


@pytest.mark.parametrize(
    ("exc_factory", "expected_continue"),
    [
        (lambda: KeyboardInterrupt(), False),
        (lambda: ExportError("0 eligible"), True),
        (lambda: OSError("unexpected disk error"), True),
    ],
)
def test_execute_single_capture_run_always_cleans_up_on_any_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
    expected_continue: bool,
) -> None:
    events: list[str] = []
    home_dir: Path = tmp_path / "home"
    exports_root: Path = tmp_path / "exports"
    dl_dir: Path = home_dir / "downloads_tmp"
    dl_dir.mkdir(parents=True)
    leftover_dl: Path = dl_dir / "partial.zip"
    leftover_dl.write_bytes(b"temp")

    fake_proc: Any = type("_P", (), {"pid": 111, "wait": lambda _s, timeout=None: 0})()

    def _fake_start(_iface: Any, pcap_path: Path, **_kw: Any) -> CaptureHandle:
        pcap_path.write_bytes(b"rawpcap")
        return CaptureHandle(
            process=fake_proc,
            pcap_path=pcap_path,
            pid_file=home_dir / "active_capture.pid",
            uses_sudo=True,
        )

    def _fake_stop(_h: CaptureHandle) -> Path:
        events.append("stop_capture")
        return tmp_path / "x"

    monkeypatch.setattr(cli, "inspect_nic_offloads", _clean_offload)
    monkeypatch.setattr(cli, "ensure_firefox_profile", lambda p, _d: p)
    monkeypatch.setattr(cli, "launch_firefox_warmup", lambda *_a, **_kw: fake_proc)
    monkeypatch.setattr(cli, "verify_linux_sudo", lambda: None)
    monkeypatch.setattr(cli, "start_packet_capture", _fake_start)
    monkeypatch.setattr(cli, "stop_packet_capture", _fake_stop)
    monkeypatch.setattr(cli, "terminate_collector_browser", lambda *_a, **_kw: events.append("term_browser"))
    monkeypatch.setattr(cli, "reap_process", lambda *_a, **_kw: events.append("reap_browser"))

    def _boom(**_kw: Any) -> None:
        raise exc_factory()

    monkeypatch.setattr(cli, "_run_capture_window", _boom)

    buf = StringIO()
    should_continue: bool = cli._execute_single_capture_run(
        console=Console(file=buf, force_terminal=False),
        spec=PRESET_SPECS[AppPreset.YOUTUBE],
        call_mode=CallMode.NONE,
        manifest=_sample_manifest(),
        iface=ActiveInterface(name="wlan0", local_ips=frozenset({"192.168.1.50"})),
        tshark_bin=Path("/usr/bin/tshark"),
        idle_remote_ips=frozenset(),
        home_dir=home_dir,
        exports_root=exports_root,
        has_netflix=True,
        keep_raw=False,
        batch_offset=0,
    )

    assert should_continue is expected_continue
    assert "stop_capture" in events
    assert "term_browser" in events
    assert "reap_browser" in events
    assert "[VOIDED]" in buf.getvalue()
    assert list((home_dir / "staging").iterdir()) == []
    assert list(dl_dir.iterdir()) == []
    assert not exports_root.exists()


def test_batch_loop_stops_immediately_on_ctrl_c(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    def _fake_exec(**kw: Any) -> bool:
        calls.append(int(kw["batch_offset"]))
        return False  # Simulate Ctrl+C on Run 1

    monkeypatch.setattr(cli, "_execute_single_capture_run", _fake_exec)
    buf = StringIO()
    cli._run_preset_batch(
        console=Console(file=buf, force_terminal=False),
        spec=PRESET_SPECS[AppPreset.YOUTUBE],
        call_mode=CallMode.NONE,
        loop_count=5,
        manifest=_sample_manifest(),
        iface=ActiveInterface(name="wlan0", local_ips=frozenset({"192.168.1.50"})),
        tshark_bin=Path("/usr/bin/tshark"),
        idle_remote_ips=frozenset(),
        home_dir=tmp_path / "home",
        exports_root=tmp_path / "exports",
        has_netflix=True,
        keep_raw=False,
    )
    assert calls == [0]
    assert "Batch cancelled" in buf.getvalue()


def test_pre_capture_offload_recheck_blocks_when_re_enabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli,
        "inspect_nic_offloads",
        lambda _iface: OffloadState(adapter_name="wlan0", flags={"generic-receive-offload": "on"}),
    )
    buf = StringIO()
    with pytest.raises(OffloadBlockedError, match="turned back ON"):
        cli._execute_single_capture_run(
            console=Console(file=buf, force_terminal=False),
            spec=PRESET_SPECS[AppPreset.YOUTUBE],
            call_mode=CallMode.NONE,
            manifest=_sample_manifest(),
            iface=ActiveInterface(name="wlan0", local_ips=frozenset({"192.168.1.50"})),
            tshark_bin=Path("/usr/bin/tshark"),
            idle_remote_ips=frozenset(),
            home_dir=tmp_path / "home",
            exports_root=tmp_path / "exports",
            has_netflix=True,
            keep_raw=False,
            batch_offset=0,
        )
