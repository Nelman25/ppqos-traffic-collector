"""Unified interactive contributor CLI (ppqos-collect)."""

from __future__ import annotations

import argparse
import logging
import select
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.prompt import IntPrompt, Prompt
from rich.text import Text

from collector.anonymizer import (
    ExportError,
    PiiAuditError,
    build_session_id,
    delete_path_with_retry,
    export_session_atomically,
)
from collector.browser import (
    ensure_chrome_profile,
    ensure_firefox_profile,
    launch_chrome_warmup,
    launch_firefox_warmup,
    open_url_in_collector_firefox,
    open_urls_in_collector_chrome,
    reap_process,
    terminate_collector_browser,
)
from collector.capture import (
    CaptureError,
    CaptureHandle,
    resolve_active_interface,
    start_packet_capture,
    stop_packet_capture,
)
from collector.extractor import TsharkExtractionError, extract_blind_flows
from collector.manifest import DEFAULT_HOME_DIR, DEFAULT_MANIFEST_PATH, ManifestError, load_manifest
from collector.oracle import run_oracle_grading
from collector.preflight import (
    OffloadBlockedError,
    PreflightError,
    acquire_collector_lock,
    assert_not_root_on_linux,
    detect_active_vpn_adapters,
    disable_and_verify_offloads,
    inspect_nic_offloads,
    load_or_require_idle_baseline,
    locate_chrome_binary,
    offload_state_enabled_flags,
    release_collector_lock,
    restore_nic_offloads,
    run_startup_hygiene_sweeper,
    save_idle_baseline,
    verify_linux_sudo,
    verify_required_tools,
    verify_tshark_version,
)
from collector.presets import (
    PresetSpec,
    find_webrtc_dump,
    get_active_presets,
    select_batch_urls,
    wait_for_download_completion,
)
from collector.schemas import (
    ActiveInterface,
    AppPreset,
    CallMode,
    ExportedSessionReceipt,
    InstallManifest,
    OffloadState,
    QosClass,
)
from collector.status import (
    DEFAULT_EXPORTS_ROOT,
    compute_contributor_progress,
    render_status_dashboard,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

WINDOWS_TSHARK_CANDIDATES: Final[tuple[Path, ...]] = (
    Path(r"C:\Program Files\Wireshark\tshark.exe"),
    Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
)
IDLE_BASELINE_DURATION_S: Final[int] = 60


def _locate_tshark() -> Path:
    """Locate tshark binary on Linux or Windows."""
    found: str | None = shutil.which("tshark") or shutil.which("tshark.exe")
    if found is not None:
        return Path(found)
    for candidate in WINDOWS_TSHARK_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise PreflightError("tshark not found in PATH or C:\\Program Files\\Wireshark\\.")


def _print_voided_banner(
    console: Console,
    preset: AppPreset,
    qos_class: QosClass,
    reason: str,
) -> None:
    """Print unmistakable [VOIDED] banner confirming zero files touched exports/."""
    body: str = (
        f"[bold red][VOIDED][/bold red] Session {preset.value} ({qos_class.value}) was NOT saved.\n"
        f"Reason : {reason}\n"
        "Action : Zero files written for this run (previous saved sessions untouched). Please re-run when ready."
    )
    console.print(Panel(body, border_style="red"))


def _print_saved_banner(
    console: Console,
    receipt: ExportedSessionReceipt,
    exports_root: Path,
    manifest: InstallManifest,
    has_netflix: bool,
) -> None:
    """Print unmistakable [SAVED] completion banner with updated progress."""
    report = compute_contributor_progress(
        exports_root=exports_root,
        contributor_alias=manifest.contributor_profile.contributor_alias,
        has_netflix=has_netflix,
        network_group_tag=manifest.contributor_profile.network_group_tag,
        os_name=manifest.os.value,
        browser=manifest.contributor_profile.display_browser,
        idle_baseline_cached=True,
    )
    cls_prog = next(c for c in report.classes if c.qos_class == receipt.qos_class)
    app_prog = next((a for a in cls_prog.apps if a.app_preset == receipt.app_preset), None)
    app_str: str = (
        f"{app_prog.app_preset.value} {app_prog.eligible_flows}/{app_prog.target_flows} | "
        if app_prog is not None
        else ""
    )
    warn_line: str = (
        "\n[bold yellow]WARNING: Background congestion (> 25 MB unattributed_other) detected during this run! "
        "Saved with background_congestion_detected=true.[/bold yellow]"
        if receipt.background_congestion_detected
        else ""
    )
    body: str = (
        f"[bold green][SAVED][/bold green] Session {receipt.app_preset.value} ({receipt.qos_class.value}) completed cleanly!\n"
        f"Added   : +{receipt.eligible_flow_count} eligible flows (>= 15 post-handshake E2_quic_aware packets, offload clean)\n"
        f"Saved To: {receipt.flows_parquet_path}\n"
        f"Progress: {app_str}{cls_prog.qos_class.value} is now {cls_prog.eligible_flows} / {cls_prog.target_flows} eligible flows."
        f"{warn_line}"
    )
    console.print(Panel(body, border_style="green"))


def _clear_downloads_tmp(downloads_dir: Path) -> None:
    """Remove leftover temporary files inside the collector-private downloads_tmp folder."""
    if not downloads_dir.is_dir():
        return
    for entry in downloads_dir.iterdir():
        delete_path_with_retry(entry)


def _render_manual_timer_status(
    start_ts: float,
    requires_webrtc: bool,
    staging_dir: Path,
    downloads_dir: Path | None,
    browser: str,
    min_mtime: float | None,
) -> Text:
    """Build one frame of the in-place live manual capture timer."""
    mins, secs = divmod(int(time.monotonic() - start_ts), 60)
    if not requires_webrtc:
        return Text(f"[{mins:02d}:{secs:02d} elapsed] Recording... Press Enter when finished.", style="cyan")
    dump: Path | None = find_webrtc_dump(
        staging_dir, downloads_dir=downloads_dir, browser=browser, min_mtime=min_mtime
    )
    if dump is not None:
        dump_label: str = "webrtc-internals dump" if browser == "chrome" else "about:webrtc"
        return Text(
            f"[{mins:02d}:{secs:02d} elapsed] {dump_label} detected ({dump.name})! "
            "Hang up & press Enter to stop and save.",
            style="bold green",
        )
    action_hint: str = (
        "Download webrtc-internals dump in Chrome tab 1"
        if browser == "chrome"
        else "Save about:webrtc into staging dir above"
    )
    return Text(f"[{mins:02d}:{secs:02d} elapsed] Recording... {action_hint}, then press Enter.", style="cyan")


def _wait_guided_manual_timer(
    console: Console,
    requires_webrtc: bool,
    staging_dir: Path,
    *,
    downloads_dir: Path | None = None,
    browser: str = "firefox",
    min_mtime: float | None = None,
) -> None:
    """Display a clean in-place live elapsed timer until the contributor presses Enter."""
    start_ts: float = time.monotonic()
    if requires_webrtc:
        if browser == "chrome":
            console.print(
                "[bold]Download chrome://webrtc-internals dump[/bold] "
                f"(auto-detected in {downloads_dir or staging_dir} or {staging_dir})"
            )
        else:
            console.print(f"[bold]Save about:webrtc HTML into:[/bold] {staging_dir}")

    def _status() -> Text:
        return _render_manual_timer_status(
            start_ts, requires_webrtc, staging_dir, downloads_dir, browser, min_mtime
        )

    if not sys.platform.startswith("win"):
        with Live(_status(), console=console, refresh_per_second=4, transient=False) as live:
            while True:
                live.update(_status())
                ready, _, _ = select.select([sys.stdin], [], [], 0.25)
                if ready:
                    sys.stdin.readline()
                    break
        return

    stop_event = threading.Event()

    def _wait_for_enter() -> None:
        try:
            sys.stdin.readline()
        except OSError:
            pass
        stop_event.set()

    threading.Thread(target=_wait_for_enter, daemon=True).start()
    with Live(_status(), console=console, refresh_per_second=4, transient=False) as live:
        while not stop_event.is_set():
            live.update(_status())
            stop_event.wait(0.25)


def _capture_idle_baseline(
    console: Console,
    iface: ActiveInterface,
    tshark_bin: Path,
    manifest: InstallManifest,
    home_dir: Path,
) -> frozenset[str]:
    """Run one 60-second idle baseline capture and cache idle_remote_ips."""
    console.print(
        Panel(
            "Running 60-second [bold]idle_baseline[/bold] capture for "
            f"[cyan]{manifest.contributor_profile.network_group_tag}[/cyan].\n"
            "Keep collector Firefox closed and pause active streams/downloads for 60 seconds.",
            border_style="yellow",
        )
    )
    staging_dir: Path = home_dir / "staging" / "idle_baseline"
    staging_dir.mkdir(parents=True, exist_ok=True)
    pcap_path: Path = staging_dir / "idle.pcap"

    verify_linux_sudo()
    handle: CaptureHandle = start_packet_capture(
        iface, pcap_path, duration_s=IDLE_BASELINE_DURATION_S, home_dir=home_dir
    )
    try:
        with Live(
            Text(f"Idle baseline capturing... {IDLE_BASELINE_DURATION_S:02d}s remaining", style="yellow"),
            console=console,
            refresh_per_second=4,
            transient=False,
        ) as live:
            for remaining in range(IDLE_BASELINE_DURATION_S, 0, -1):
                live.update(Text(f"Idle baseline capturing... {remaining:02d}s remaining", style="yellow"))
                time.sleep(1.0)
            live.update(Text("Idle baseline capture complete!", style="green"))
    finally:
        stop_packet_capture(handle)

    blind = extract_blind_flows(
        pcap_path=pcap_path,
        local_ips=iface.local_ips,
        tshark_bin=tshark_bin,
        subnet_broadcasts=iface.subnet_broadcasts,
    )
    idle_ips: frozenset[str] = frozenset(flow.key.remote_ip for flow in blind.flows.values())
    save_idle_baseline(
        network_group_tag=manifest.contributor_profile.network_group_tag,
        isp_tag=manifest.contributor_profile.isp_tag,
        idle_remote_ips=idle_ips,
        home_dir=home_dir,
    )
    delete_path_with_retry(staging_dir)
    console.print(f"[green]Cached {len(idle_ips)} idle background IP(s) for this network.[/green]")
    return idle_ips


def _count_existing_preset_sessions(
    exports_root: Path,
    contributor_alias: str,
    spec: PresetSpec,
) -> int:
    """Count existing saved runs for deterministic URL catalog rotation."""
    qos_dir: Path = exports_root / contributor_alias / spec.qos_class.value
    if not qos_dir.is_dir():
        return 0
    return len(list(qos_dir.glob(f"{spec.preset.value}_*_flows.parquet")))


def _run_automated_urls(
    console: Console,
    spec: PresetSpec,
    urls: list[str],
    firefox_bin: Path,
    profile_dir: Path,
    downloads_dir: Path,
) -> None:
    """Execute automated YouTube or Public Downloads URL batch inside live capture."""
    for idx, url in enumerate(urls, start=1):
        if spec.preset == AppPreset.PUBLIC_DOWNLOADS:
            before_files: set[str] = (
                {p.name for p in downloads_dir.iterdir()} if downloads_dir.is_dir() else set()
            )
            console.print(f"[cyan]Batch [{idx}/{len(urls)}] Triggering download: {url}[/cyan]")
            open_url_in_collector_firefox(firefox_bin, profile_dir, url)
            done_file: Path | None = wait_for_download_completion(
                downloads_dir,
                before_files,
                timeout_s=float(spec.default_per_url_duration_s),
            )
            if done_file is not None:
                console.print(
                    f"[green]Download completed: {done_file.name} ({done_file.stat().st_size // (1024*1024)} MB)[/green]"
                )
            else:
                console.print("[yellow]Download watcher timed out; continuing to next item.[/yellow]")
        else:
            console.print(
                f"[cyan]Batch [{idx}/{len(urls)}] Playing video ({spec.default_per_url_duration_s}s): {url}[/cyan]"
            )
            open_url_in_collector_firefox(firefox_bin, profile_dir, url)
            with Live(
                Text(
                    f"Recording video {idx}/{len(urls)}... {spec.default_per_url_duration_s:02d}s left",
                    style="cyan",
                ),
                console=console,
                refresh_per_second=4,
                transient=False,
            ) as live:
                for remaining in range(spec.default_per_url_duration_s, 0, -1):
                    live.update(
                        Text(f"Recording video {idx}/{len(urls)}... {remaining:02d}s left", style="cyan")
                    )
                    time.sleep(1.0)
                live.update(Text(f"Finished video {idx}/{len(urls)}.", style="green"))


def _prepare_run_browser(
    console: Console,
    spec: PresetSpec,
    manifest: InstallManifest,
    home_dir: Path,
    downloads_dir: Path,
) -> tuple[Path, Path] | None:
    """Resolve and initialize isolated Firefox or Chrome profile for one capture run."""
    is_chrome: bool = spec.browser == "chrome"
    profile_dir: Path = home_dir / ("chrome_profile" if is_chrome else "firefox_profile")
    if is_chrome:
        chrome_bin: Path | None = locate_chrome_binary(manifest.contributor_profile.chrome_binary)
        if chrome_bin is None:
            _print_voided_banner(
                console,
                spec.preset,
                spec.qos_class,
                "Chrome/Chromium binary not found. Re-run ./setup.sh (or setup.ps1) to install Chromium/Chrome.",
            )
            return None
        ensure_chrome_profile(profile_dir, downloads_dir)
        return chrome_bin, profile_dir
    ensure_firefox_profile(profile_dir, downloads_dir)
    return Path(manifest.contributor_profile.browser_binary), profile_dir


def _run_capture_window(
    *,
    console: Console,
    spec: PresetSpec,
    browser_bin: Path,
    profile_dir: Path,
    staging_dir: Path,
    downloads_dir: Path,
    batch_offset: int,
    capture_start_mtime: float,
) -> None:
    """Open target URLs (automated batch or manual) while packet capture is live."""
    if spec.is_automated_batch:
        urls: list[str] = select_batch_urls(spec.preset, batch_offset, count=spec.default_urls_per_run)
        _run_automated_urls(console, spec, urls, browser_bin, profile_dir, downloads_dir)
        return
    if spec.browser == "chrome":
        open_urls_in_collector_chrome(browser_bin, profile_dir, [*spec.extra_entry_urls, spec.entry_url])
    else:
        open_url_in_collector_firefox(browser_bin, profile_dir, spec.entry_url)
    _wait_guided_manual_timer(
        console,
        spec.requires_webrtc_dump,
        staging_dir,
        downloads_dir=downloads_dir,
        browser=spec.browser,
        min_mtime=capture_start_mtime,
    )


def _grade_and_export_run(
    *,
    session_id: str,
    spec: PresetSpec,
    call_mode: CallMode,
    capture_date_utc: str,
    manifest: InstallManifest,
    iface: ActiveInterface,
    tshark_bin: Path,
    idle_remote_ips: frozenset[str],
    staging_dir: Path,
    downloads_dir: Path,
    exports_root: Path,
    pcap_path: Path,
    sslkeylog_path: Path,
    capture_start_mtime: float,
    keep_raw: bool,
) -> ExportedSessionReceipt:
    """Run blind extraction, Offline Oracle v2 grading, and atomic PII-audited export."""
    blind_res = extract_blind_flows(
        pcap_path=pcap_path,
        local_ips=iface.local_ips,
        tshark_bin=tshark_bin,
        subnet_broadcasts=iface.subnet_broadcasts,
    )
    webrtc_dump: Path | None = (
        find_webrtc_dump(
            staging_dir,
            downloads_dir=downloads_dir,
            browser=spec.browser,
            min_mtime=capture_start_mtime,
        )
        if spec.requires_webrtc_dump
        else None
    )
    oracle_res = run_oracle_grading(
        pcap_path=pcap_path,
        sslkeylog_path=sslkeylog_path if sslkeylog_path.is_file() else None,
        webrtc_html_path=webrtc_dump,
        app_preset=spec.preset,
        blind_result=blind_res,
        idle_remote_ips=idle_remote_ips,
        tshark_bin=tshark_bin,
        local_ips=iface.local_ips,
    )
    raw_paths: list[Path] = [pcap_path, sslkeylog_path]
    if webrtc_dump is not None:
        raw_paths.append(webrtc_dump)
    if downloads_dir.is_dir():
        raw_paths.extend(downloads_dir.iterdir())
    return export_session_atomically(
        session_id=session_id,
        profile=manifest.contributor_profile,
        os_name=manifest.os,
        app_preset=spec.preset,
        expected_qos_class=spec.qos_class,
        call_mode=call_mode,
        capture_date_utc=capture_date_utc,
        offload_precheck_passed=True,
        blind_result=blind_res,
        oracle_result=oracle_res,
        staging_dir=staging_dir,
        exports_root=exports_root,
        raw_paths_to_delete=raw_paths,
        keep_raw=keep_raw,
        browser_override=spec.browser,
    )


def _execute_single_capture_run(
    *,
    console: Console,
    spec: PresetSpec,
    call_mode: CallMode,
    manifest: InstallManifest,
    iface: ActiveInterface,
    tshark_bin: Path,
    idle_remote_ips: frozenset[str],
    home_dir: Path,
    exports_root: Path,
    has_netflix: bool,
    keep_raw: bool,
    batch_offset: int,
) -> bool:
    """Execute one atomic capture -> extract -> oracle -> export run.

    Returns ``False`` if cancelled via ``Ctrl+C`` so callers can stop multi-run batches.
    """
    live_offloads: OffloadState = inspect_nic_offloads(iface.name)
    re_enabled: list[str] = offload_state_enabled_flags(live_offloads)
    if re_enabled:
        raise OffloadBlockedError(
            f"NIC offload flag(s) turned back ON before capture ({re_enabled}). "
            "See docs/guides/troubleshooting-nic-offloading.md."
        )

    capture_date_utc: str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    session_id: str = build_session_id(
        manifest.contributor_profile.contributor_alias, spec.preset, capture_date_utc
    )
    staging_dir: Path = home_dir / "staging" / session_id
    staging_dir.mkdir(parents=True, exist_ok=True)
    downloads_dir: Path = home_dir / "downloads_tmp"
    if not keep_raw:
        _clear_downloads_tmp(downloads_dir)

    prepared = _prepare_run_browser(console, spec, manifest, home_dir, downloads_dir)
    if prepared is None:
        if not keep_raw:
            delete_path_with_retry(staging_dir)
        return True
    browser_bin, profile_dir = prepared
    pcap_path: Path = staging_dir / "traffic.pcap"
    sslkeylog_path: Path = staging_dir / "sslkeys.log"

    dump_note: str = ""
    if spec.requires_webrtc_dump:
        dump_note = (
            f"\n\n[bold]Chrome webrtc-internals auto-download dir:[/bold] {downloads_dir}"
            if spec.browser == "chrome"
            else f"\n\n[bold]Staging folder for about:webrtc:[/bold] {staging_dir}"
        )
    console.print(
        Panel(
            "\n".join(f"- {line}" for line in spec.checklist) + dump_note,
            title=f"Starting {spec.display_name} ({session_id})",
            border_style="cyan",
        )
    )

    cap_handle: CaptureHandle | None = None
    browser_proc: subprocess.Popen[bytes] | None = None
    succeeded: bool = False
    try:
        if spec.browser == "chrome":
            console.print("[cyan]Launching isolated Chrome/Chromium (about:blank 10s warmup)...[/cyan]")
            browser_proc = launch_chrome_warmup(browser_bin, profile_dir, sslkeylog_path, warmup_s=10)
        else:
            console.print("[cyan]Launching isolated Firefox (about:blank 15s warmup)...[/cyan]")
            browser_proc = launch_firefox_warmup(browser_bin, profile_dir, sslkeylog_path, warmup_s=15)

        verify_linux_sudo()
        console.print("[cyan]Starting packet capture BEFORE opening target URL...[/cyan]")
        cap_handle = start_packet_capture(iface, pcap_path, home_dir=home_dir)
        capture_start_mtime: float = time.time() - 1.0

        _run_capture_window(
            console=console,
            spec=spec,
            browser_bin=browser_bin,
            profile_dir=profile_dir,
            staging_dir=staging_dir,
            downloads_dir=downloads_dir,
            batch_offset=batch_offset,
            capture_start_mtime=capture_start_mtime,
        )
        stop_packet_capture(cap_handle)
        cap_handle = None
        terminate_collector_browser(profile_dir, browser=spec.browser)
        reap_process(browser_proc)
        browser_proc = None

        console.print("[cyan]Running Blind 100-Packet Extractor & Offline Oracle v2...[/cyan]")
        receipt = _grade_and_export_run(
            session_id=session_id,
            spec=spec,
            call_mode=call_mode,
            capture_date_utc=capture_date_utc,
            manifest=manifest,
            iface=iface,
            tshark_bin=tshark_bin,
            idle_remote_ips=idle_remote_ips,
            staging_dir=staging_dir,
            downloads_dir=downloads_dir,
            exports_root=exports_root,
            pcap_path=pcap_path,
            sslkeylog_path=sslkeylog_path,
            capture_start_mtime=capture_start_mtime,
            keep_raw=keep_raw,
        )
        succeeded = True
        _print_saved_banner(console, receipt, exports_root, manifest, has_netflix)
        return True
    except KeyboardInterrupt:
        _print_voided_banner(console, spec.preset, spec.qos_class, "Interrupted by contributor (Ctrl+C).")
        return False
    except (ExportError, PiiAuditError, TsharkExtractionError, CaptureError) as exc:
        _print_voided_banner(console, spec.preset, spec.qos_class, str(exc))
        return True
    except Exception as exc:
        logger.exception("Unexpected error during capture session %s", session_id)
        _print_voided_banner(console, spec.preset, spec.qos_class, f"Unexpected error: {exc}")
        return True
    finally:
        if cap_handle is not None:
            try:
                stop_packet_capture(cap_handle)
            except Exception as exc:
                logger.warning("Cleanup stop_packet_capture warning: %s", exc)
        if browser_proc is not None or not succeeded:
            try:
                terminate_collector_browser(profile_dir, browser=spec.browser)
            except Exception as exc:
                logger.warning("Cleanup terminate_collector_browser warning: %s", exc)
            reap_process(browser_proc)
        if not keep_raw:
            try:
                delete_path_with_retry(staging_dir)
                if not succeeded:
                    _clear_downloads_tmp(downloads_dir)
            except OSError as exc:
                logger.warning("Cleanup staging removal warning: %s", exc)


def _prompt_call_mode(console: Console) -> CallMode:
    """Prompt contributor for video vs audio_only call mode."""
    choice: str = Prompt.ask(
        "Select call mode ([bold]1[/bold]=video, [bold]2[/bold]=audio_only)",
        choices=["1", "2"],
        default="1",
        console=console,
    )
    return CallMode.VIDEO if choice == "1" else CallMode.AUDIO_ONLY


def _run_preset_batch(
    *,
    console: Console,
    spec: PresetSpec,
    call_mode: CallMode,
    loop_count: int,
    manifest: InstallManifest,
    iface: ActiveInterface,
    tshark_bin: Path,
    idle_remote_ips: frozenset[str],
    home_dir: Path,
    exports_root: Path,
    has_netflix: bool,
    keep_raw: bool,
) -> None:
    """Run ``loop_count`` atomic sessions, stopping early if contributor presses Ctrl+C."""
    base_offset: int = _count_existing_preset_sessions(
        exports_root, manifest.contributor_profile.contributor_alias, spec
    )
    for run_idx in range(loop_count):
        if loop_count > 1:
            console.print(f"\n[bold magenta]=== Automated Run {run_idx + 1} / {loop_count} ===[/bold magenta]")
        should_continue: bool = _execute_single_capture_run(
            console=console,
            spec=spec,
            call_mode=call_mode,
            manifest=manifest,
            iface=iface,
            tshark_bin=tshark_bin,
            idle_remote_ips=idle_remote_ips,
            home_dir=home_dir,
            exports_root=exports_root,
            has_netflix=has_netflix,
            keep_raw=keep_raw,
            batch_offset=base_offset + run_idx,
        )
        if not should_continue:
            if loop_count > 1:
                console.print("[yellow]Batch cancelled by contributor; returning to menu.[/yellow]")
            break


def _run_interactive_menu(
    console: Console,
    manifest: InstallManifest,
    iface: ActiveInterface,
    tshark_bin: Path,
    idle_remote_ips: frozenset[str],
    home_dir: Path,
    exports_root: Path,
    has_netflix: bool,
    keep_raw: bool,
) -> None:
    """Main interactive contributor loop."""
    presets: list[PresetSpec] = get_active_presets(has_netflix=has_netflix)
    current_idle: frozenset[str] = idle_remote_ips

    while True:
        report = compute_contributor_progress(
            exports_root=exports_root,
            contributor_alias=manifest.contributor_profile.contributor_alias,
            has_netflix=has_netflix,
            network_group_tag=manifest.contributor_profile.network_group_tag,
            os_name=manifest.os.value,
            browser=manifest.contributor_profile.display_browser,
            idle_baseline_cached=True,
        )
        render_status_dashboard(report, console=console)

        console.print("[bold]Capture Menu:[/bold]")
        for idx, spec in enumerate(presets, start=1):
            console.print(f"  [cyan]{idx:2d}[/cyan]. [{spec.qos_class.value}] {spec.display_name}")
        console.print("  [cyan] r[/cyan]. Refresh 60s Idle Baseline")
        console.print("  [cyan] q[/cyan]. Quit & Restore NIC Offloads")

        valid_choices: list[str] = [str(i) for i in range(1, len(presets) + 1)] + ["r", "q"]
        selection: str = Prompt.ask("Choose an option", choices=valid_choices, console=console)
        if selection == "q":
            return
        if selection == "r":
            current_idle = _capture_idle_baseline(console, iface, tshark_bin, manifest, home_dir)
            continue

        spec = presets[int(selection) - 1]
        call_mode: CallMode = _prompt_call_mode(console) if spec.prompts_call_mode else CallMode.NONE
        loop_count: int = 1
        if spec.is_automated_batch:
            loop_count = IntPrompt.ask(
                "How many consecutive atomic runs (with Firefox restart between runs)?",
                default=1,
                console=console,
            )
            loop_count = max(1, min(loop_count, 10))

        _run_preset_batch(
            console=console,
            spec=spec,
            call_mode=call_mode,
            loop_count=loop_count,
            manifest=manifest,
            iface=iface,
            tshark_bin=tshark_bin,
            idle_remote_ips=current_idle,
            home_dir=home_dir,
            exports_root=exports_root,
            has_netflix=has_netflix,
            keep_raw=keep_raw,
        )


def _run_preflight_checks(
    console: Console,
    manifest: InstallManifest,
    dirty_marker: Path,
) -> tuple[ActiveInterface, Path, OffloadState, bool]:
    """Execute mandatory preflight guardrails and disable active NIC offloads."""
    tshark_bin: Path = _locate_tshark()
    tshark_ver = verify_tshark_version(tshark_bin)
    verify_required_tools(Path(manifest.contributor_profile.browser_binary))
    verify_linux_sudo()
    console.print(f"[green]Pre-flight OK: tshark {tshark_ver[0]}.{tshark_ver[1]}.{tshark_ver[2]}[/green]")

    vpns: list[str] = detect_active_vpn_adapters()
    if vpns:
        raise PreflightError(
            f"Active VPN/tunnel adapter(s) detected: {vpns}. Disconnect VPN before capturing."
        )

    active_iface: ActiveInterface = resolve_active_interface()
    original_offloads: OffloadState = inspect_nic_offloads(active_iface.name)
    had_enabled: bool = bool(offload_state_enabled_flags(original_offloads))
    disable_and_verify_offloads(active_iface.name, original_offloads, dirty_marker_path=dirty_marker)
    console.print(f"[green]Pre-flight OK: All TCP+UDP NIC offloads OFF on {active_iface.name}[/green]")
    return active_iface, tshark_bin, original_offloads, had_enabled


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for ``ppqos-collect``."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description="ppqos-traffic-collector interactive contributor CLI.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--home-dir", type=Path, default=DEFAULT_HOME_DIR)
    parser.add_argument("--exports-root", type=Path, default=DEFAULT_EXPORTS_ROOT)
    parser.add_argument("--keep-raw", action="store_true", help="Retain raw PCAP/sslkeys locally for debugging.")
    parser.add_argument("--refresh-baseline", action="store_true", help="Force re-capturing 60s idle baseline.")
    parser.add_argument("--no-netflix", action="store_true", help="Use YouTube 35 + Spotify 35 quota fallback.")
    args = parser.parse_args(argv)

    console = Console()
    dirty_marker: Path = args.home_dir / "offload_dirty.json"
    original_offloads: OffloadState | None = None
    active_iface: ActiveInterface | None = None
    offloads_modified: bool = False
    lock_acquired: bool = False

    try:
        acquire_collector_lock(args.home_dir)
        lock_acquired = True
        run_startup_hygiene_sweeper(args.home_dir)
        assert_not_root_on_linux()
        manifest: InstallManifest = load_manifest(args.manifest)
        active_iface, tshark_bin, original_offloads, offloads_modified = _run_preflight_checks(
            console, manifest, dirty_marker
        )
        idle_ips: frozenset[str] | None = load_or_require_idle_baseline(
            network_group_tag=manifest.contributor_profile.network_group_tag,
            isp_tag=manifest.contributor_profile.isp_tag,
            home_dir=args.home_dir,
            refresh=args.refresh_baseline,
        )
        if idle_ips is None:
            idle_ips = _capture_idle_baseline(console, active_iface, tshark_bin, manifest, args.home_dir)

        has_netflix: bool = False if args.no_netflix else manifest.contributor_profile.has_netflix
        _run_interactive_menu(
            console=console,
            manifest=manifest,
            iface=active_iface,
            tshark_bin=tshark_bin,
            idle_remote_ips=idle_ips,
            home_dir=args.home_dir,
            exports_root=args.exports_root,
            has_netflix=has_netflix,
            keep_raw=args.keep_raw,
        )
        return 0
    except (ManifestError, PreflightError, OffloadBlockedError, CaptureError) as exc:
        console.print(f"[bold red]Pre-Flight Blocked:[/bold red] {exc}")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]Exiting ppqos-collect cleanly...[/yellow]")
        return 0
    finally:
        if active_iface is not None and original_offloads is not None and offloads_modified:
            console.print(f"[cyan]Restoring original NIC offloads on {active_iface.name}...[/cyan]")
            restore_nic_offloads(active_iface.name, original_offloads, dirty_marker_path=dirty_marker)
        if lock_acquired:
            release_collector_lock(args.home_dir)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
