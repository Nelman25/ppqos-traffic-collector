"""Local contributor progress dashboard (ppqos-status) with <= 8/session parity."""

from __future__ import annotations

import argparse
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pandas as pd
import pyarrow.parquet as pq
from rich.console import Console
from rich.table import Table

from collector.manifest import DEFAULT_HOME_DIR, DEFAULT_MANIFEST_PATH, ManifestError, load_manifest
from collector.preflight import load_or_require_idle_baseline, run_startup_hygiene_sweeper
from collector.schemas import (
    MAX_FLOWS_PER_SESSION_CAP,
    MIN_E2_QUIC_AWARE_PACKETS,
    PER_APP_TARGET,
    PER_APP_TARGET_NO_NETFLIX,
    PER_CLASS_TARGET,
    AppPreset,
    AppProgress,
    CallMode,
    ClassProgress,
    ProgressReport,
    QosClass,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

def _resolve_default_exports_root() -> Path:
    """Anchor default exports/ to the cloned repository root for editable installs."""
    repo_root: Path = Path(__file__).resolve().parent.parent
    if (repo_root / "pyproject.toml").is_file():
        return repo_root / "exports"
    return Path("exports")


DEFAULT_EXPORTS_ROOT: Final[Path] = _resolve_default_exports_root()
DIRECTION_TRACKED_APPS: Final[frozenset[AppPreset]] = frozenset(
    {AppPreset.GOOGLE_DRIVE, AppPreset.MS_TEAMS_FILES}
)


def _active_app_targets(
    *,
    has_netflix: bool,
) -> dict[QosClass, list[tuple[AppPreset, int]]]:
    """Return ordered per-class (AppPreset, target) lists honoring No-Netflix fallback."""
    base_targets: dict[AppPreset, int] = (
        dict(PER_APP_TARGET) if has_netflix else dict(PER_APP_TARGET_NO_NETFLIX)
    )
    rt_apps: list[tuple[AppPreset, int]] = [
        (AppPreset.GOOGLE_MEET, base_targets[AppPreset.GOOGLE_MEET]),
        (AppPreset.MS_TEAMS, base_targets[AppPreset.MS_TEAMS]),
        (AppPreset.ZOOM_WEB, base_targets[AppPreset.ZOOM_WEB]),
        (AppPreset.DISCORD_WEB, base_targets[AppPreset.DISCORD_WEB]),
        (AppPreset.MESSENGER_CALL, base_targets[AppPreset.MESSENGER_CALL]),
    ]
    mm_apps: list[tuple[AppPreset, int]] = [
        (AppPreset.YOUTUBE, base_targets[AppPreset.YOUTUBE]),
    ]
    if has_netflix:
        mm_apps.append((AppPreset.NETFLIX, base_targets[AppPreset.NETFLIX]))
    mm_apps.append((AppPreset.SPOTIFY, base_targets[AppPreset.SPOTIFY]))

    bulk_apps: list[tuple[AppPreset, int]] = [
        (AppPreset.PUBLIC_DOWNLOADS, base_targets[AppPreset.PUBLIC_DOWNLOADS]),
        (AppPreset.GOOGLE_DRIVE, base_targets[AppPreset.GOOGLE_DRIVE]),
        (AppPreset.MS_TEAMS_FILES, base_targets[AppPreset.MS_TEAMS_FILES]),
    ]
    return {
        QosClass.REAL_TIME: rt_apps,
        QosClass.MULTIMEDIA: mm_apps,
        QosClass.BULK: bulk_apps,
    }


def _read_eligible_rows(parquet_path: Path) -> pd.DataFrame:
    """Load a single *_flows.parquet and filter strictly to quota-eligible rows."""
    df: pd.DataFrame = pq.read_table(parquet_path).to_pandas()
    if df.empty:
        return df

    eligible_mask: pd.Series[bool] = (
        df["meets_n15_quota"].astype(bool)
        & df["offload_clean"].astype(bool)
        & df["tcp_syn_initiated"].astype(bool)
        & (df["e2_quic_aware_packets"].astype(int) >= MIN_E2_QUIC_AWARE_PACKETS)
    )
    filtered: pd.DataFrame = df.loc[eligible_mask].copy()
    if not filtered.empty and "flow_hash" in filtered.columns:
        filtered = filtered.sort_values("flow_hash", kind="mergesort")
    return filtered


@dataclass
class _AggregatedCounts:
    """Intermediate per-(qos_class, app_preset) counters after <=8/session capping."""

    eligible: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))
    video: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))
    audio: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))
    down: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))
    up: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))


def _collect_capped_session_counts(contrib_dir: Path) -> _AggregatedCounts:
    """Scan all *_flows.parquet files under contrib_dir and apply <=8 flows/session cap."""
    session_rows: dict[tuple[str, str, str], list[pd.DataFrame]] = defaultdict(list)
    for qos_class in QosClass:
        qos_dir: Path = contrib_dir / qos_class.value
        if not qos_dir.is_dir():
            continue
        for parquet_path in sorted(qos_dir.glob("*_flows.parquet")):
            try:
                eligible_df: pd.DataFrame = _read_eligible_rows(parquet_path)
            except Exception as exc:
                logger.warning("Skipping unreadable Parquet %s: %s", parquet_path, exc)
                continue
            if eligible_df.empty:
                continue
            for (app_val, sess_val), group_df in eligible_df.groupby(
                ["app_preset", "session_id"], sort=True
            ):
                session_rows[(qos_class.value, str(app_val), str(sess_val))].append(group_df)

    counts = _AggregatedCounts()
    for (qos_val, app_val, _sess_val), parts in session_rows.items():
        combined: pd.DataFrame = pd.concat(parts, ignore_index=True)
        if "flow_hash" in combined.columns:
            combined = combined.drop_duplicates(subset=["flow_hash"]).sort_values(
                "flow_hash", kind="mergesort"
            )
        capped: pd.DataFrame = combined.head(MAX_FLOWS_PER_SESSION_CAP)
        pair_key: tuple[str, str] = (qos_val, app_val)
        counts.eligible[pair_key] += len(capped)
        if "call_mode" in capped.columns:
            counts.video[pair_key] += int((capped["call_mode"] == CallMode.VIDEO.value).sum())
            counts.audio[pair_key] += int((capped["call_mode"] == CallMode.AUDIO_ONLY.value).sum())
        if "fwd_byte_ratio" in capped.columns:
            ratios = capped["fwd_byte_ratio"].astype(float)
            counts.up[pair_key] += int((ratios >= 0.5).sum())
            counts.down[pair_key] += int((ratios < 0.5).sum())
    return counts


def _build_class_progress_list(
    counts: _AggregatedCounts,
    *,
    has_netflix: bool,
) -> tuple[ClassProgress, ...]:
    """Assemble ClassProgress items honoring per-app targets and No-Netflix fallback."""
    targets_by_class = _active_app_targets(has_netflix=has_netflix)
    class_progress_list: list[ClassProgress] = []
    for qos_class in QosClass:
        app_items: list[AppProgress] = []
        class_total: int = 0
        seen_apps: set[str] = set()
        for preset, target in targets_by_class[qos_class]:
            seen_apps.add(preset.value)
            pair_key: tuple[str, str] = (qos_class.value, preset.value)
            count: int = counts.eligible.get(pair_key, 0)
            class_total += count
            app_items.append(
                AppProgress(
                    app_preset=preset,
                    qos_class=qos_class,
                    eligible_flows=count,
                    target_flows=target,
                    video_flows=counts.video.get(pair_key, 0),
                    audio_only_flows=counts.audio.get(pair_key, 0),
                    download_flows=counts.down.get(pair_key, 0),
                    upload_flows=counts.up.get(pair_key, 0),
                )
            )
        for (q_val, a_val), extra_count in counts.eligible.items():
            if q_val == qos_class.value and a_val not in seen_apps:
                class_total += extra_count

        class_progress_list.append(
            ClassProgress(
                qos_class=qos_class,
                eligible_flows=class_total,
                target_flows=PER_CLASS_TARGET[qos_class],
                apps=tuple(app_items),
            )
        )
    return tuple(class_progress_list)


def compute_contributor_progress(
    exports_root: Path,
    contributor_alias: str,
    *,
    has_netflix: bool = True,
    network_group_tag: str = "unknown",
    os_name: str = "unknown",
    browser: str = "firefox",
    idle_baseline_cached: bool = False,
) -> ProgressReport:
    """Compute exact contributor progress with <= 8 flows/session cap parity."""
    contrib_dir: Path = exports_root / contributor_alias
    counts: _AggregatedCounts = _collect_capped_session_counts(contrib_dir)
    return ProgressReport(
        contributor_alias=contributor_alias,
        network_group_tag=network_group_tag,
        os=os_name,
        browser=browser,
        idle_baseline_cached=idle_baseline_cached,
        has_netflix=has_netflix,
        classes=_build_class_progress_list(counts, has_netflix=has_netflix),
        exports_dir=contrib_dir,
    )


def _format_app_cell(app: AppProgress) -> str:
    """Format one app's count and optional video/audio or down/up hint."""
    base: str = f"{app.app_preset.value}: {app.eligible_flows}/{app.target_flows}"
    if app.qos_class == QosClass.REAL_TIME:
        return f"{base} (vid:{app.video_flows}, aud:{app.audio_only_flows})"
    if app.app_preset in DIRECTION_TRACKED_APPS:
        return f"{base} (dn:{app.download_flows}, up:{app.upload_flows})"
    return base


def render_status_dashboard(report: ProgressReport, console: Console | None = None) -> None:
    """Render the ppqos-status Rich terminal dashboard."""
    out: Console = console or Console()
    header: str = (
        f"ppqos-status ({report.contributor_alias} | {report.network_group_tag} "
        f"| {report.os} | {report.browser})"
    )
    out.print(f"\n[bold cyan]=== {header} ===[/bold cyan]")
    baseline_text: str = (
        f"[green]CACHED ({report.network_group_tag})[/green]"
        if report.idle_baseline_cached
        else "[yellow]NOT CACHED (will run 60s baseline on next capture)[/yellow]"
    )
    out.print(f"Idle Baseline : {baseline_text}")
    if not report.has_netflix:
        out.print("Netflix Mode  : [yellow]NO-NETFLIX FALLBACK (YouTube 35 + Spotify 35)[/yellow]")

    table = Table(show_header=True, header_style="bold")
    table.add_column("QoS Class", style="bold")
    table.add_column("Eligible / Target", justify="right")
    table.add_column("Per-App Breakdown (<=8/session cap)")

    needed_parts: list[str] = []
    for cls in report.classes:
        if cls.is_done:
            status_str: str = f"[bold green]{cls.eligible_flows} / {cls.target_flows} DONE![/bold green]"
        elif cls.eligible_flows >= cls.target_flows:
            status_str = f"[yellow]{cls.eligible_flows} / {cls.target_flows} (apps short!)[/yellow]"
        else:
            status_str = f"{cls.eligible_flows} / {cls.target_flows}"
        breakdown: str = " | ".join(_format_app_cell(app) for app in cls.apps)
        table.add_row(cls.qos_class.value, status_str, breakdown)
        if not cls.is_done:
            remaining: int = max(0, cls.target_flows - cls.eligible_flows)
            short_apps: list[str] = [
                f"{app.app_preset.value} (+{app.target_flows - app.eligible_flows})"
                for app in cls.apps
                if app.eligible_flows < app.target_flows
            ]
            if remaining > 0:
                needed_parts.append(f"+{remaining} {cls.qos_class.value}")
            elif short_apps:
                needed_parts.append(f"{cls.qos_class.value} apps: {', '.join(short_apps)}")

    out.print(table)
    if report.all_done:
        out.print("[bold green]Status: ALL CLASSES DONE! Ready for Google Drive upload.[/bold green]")
    else:
        out.print(f"[yellow]Status: Need {', '.join(needed_parts)}.[/yellow]")
    out.print(f"Upload Folder (when all DONE): [bold]{report.exports_dir}/[/bold] -> Google Drive link\n")


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for ``ppqos-status``."""
    parser = argparse.ArgumentParser(description="Show local ppqos-traffic-collector progress.")
    parser.add_argument("--exports-root", type=Path, default=DEFAULT_EXPORTS_ROOT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--home-dir", type=Path, default=DEFAULT_HOME_DIR)
    parser.add_argument("--alias", type=str, default=None)
    parser.add_argument("--no-netflix", action="store_true")
    args = parser.parse_args(argv)

    try:
        run_startup_hygiene_sweeper(args.home_dir)
    except Exception as exc:
        logger.warning("Startup hygiene sweeper warning: %s", exc)

    alias: str = args.alias or "contrib_00"
    net_tag: str = "unknown"
    isp_tag: str = "unknown"
    os_name: str = "unknown"
    browser: str = "firefox"
    has_netflix: bool = not args.no_netflix

    try:
        manifest = load_manifest(args.manifest)
        alias = args.alias or manifest.contributor_profile.contributor_alias
        net_tag = manifest.contributor_profile.network_group_tag
        isp_tag = manifest.contributor_profile.isp_tag
        os_name = manifest.os.value
        browser = manifest.contributor_profile.display_browser
        if not args.no_netflix:
            has_netflix = manifest.contributor_profile.has_netflix
    except ManifestError as exc:
        if args.alias is None:
            Console().print(f"[red]Error: {exc}[/red]")
            return 1

    baseline_cached: bool = (
        load_or_require_idle_baseline(net_tag, isp_tag, home_dir=args.home_dir) is not None
    )
    report = compute_contributor_progress(
        exports_root=args.exports_root,
        contributor_alias=alias,
        has_netflix=has_netflix,
        network_group_tag=net_tag,
        os_name=os_name,
        browser=browser,
        idle_baseline_cached=baseline_cached,
    )
    render_status_dashboard(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
