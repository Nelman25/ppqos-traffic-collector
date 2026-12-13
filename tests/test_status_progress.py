"""Acceptance tests for ppqos-status progress counting, <=8/session cap, and fallbacks."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from rich.console import Console

from collector.schemas import (
    FLOWS_PARQUET_COLUMNS,
    FLOWS_PARQUET_SCHEMA,
    AppPreset,
    CallMode,
    QosClass,
)
from collector.status import compute_contributor_progress, render_status_dashboard


def _write_flows_parquet(
    exports_root: Path,
    contributor_alias: str,
    qos_class: QosClass,
    app_preset: AppPreset,
    session_id: str,
    count: int,
    *,
    meets_n15: bool = True,
    call_mode: CallMode = CallMode.NONE,
    fwd_byte_ratio: float = 0.2,
    file_suffix: str = "a",
) -> None:
    qos_dir: Path = exports_root / contributor_alias / qos_class.value
    qos_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, object]] = []
    for idx in range(count):
        rows.append(
            {
                "flow_hash": f"{idx:016x}",
                "session_id": session_id,
                "contributor_alias": contributor_alias,
                "isp_tag": "pldt_fiber",
                "network_group_tag": "home_04_pldt",
                "os": "linux",
                "browser": "firefox",
                "app_preset": app_preset.value,
                "qos_class": qos_class.value,
                "protocol": "UDP",
                "webrtc_transport": "none",
                "call_mode": call_mode.value,
                "ip_version": 4,
                "tcp_syn_initiated": True,
                "initiator_is_client": True,
                "had_clock_jitter": False,
                "rfc7983_crosscheck_pass": False,
                "total_packets": 30,
                "total_ip_bytes": 30000,
                "total_l4_payload_bytes": 28000,
                "duration_s": 25.0,
                "fwd_byte_ratio": fwd_byte_ratio,
                "e2_quic_aware_packets": 20 if meets_n15 else 10,
                "meets_n15_quota": meets_n15,
                "oracle_evidence_code": "mm_yt_decrypted_videoplayback",
                "offload_clean": True,
            }
        )
    df = pd.DataFrame(rows, columns=list(FLOWS_PARQUET_COLUMNS))
    out_path: Path = qos_dir / f"{app_preset.value}_20261208_{file_suffix}_flows.parquet"
    pq.write_table(pa.Table.from_pandas(df, schema=FLOWS_PARQUET_SCHEMA, preserve_index=False), out_path)


def test_session_cap_8_and_ineligible_exclusion(tmp_path: Path) -> None:
    # Single 15-flow mega-session must contribute at most 8 eligible flows
    _write_flows_parquet(
        tmp_path,
        "contrib_04",
        QosClass.MULTIMEDIA,
        AppPreset.YOUTUBE,
        "contrib_04_youtube_20261208_aaaa",
        15,
        meets_n15=True,
        file_suffix="aaaa",
    )
    # Second pause/resume session adds +4 flows -> 8 + 4 = 12
    _write_flows_parquet(
        tmp_path,
        "contrib_04",
        QosClass.MULTIMEDIA,
        AppPreset.YOUTUBE,
        "contrib_04_youtube_20261208_bbbb",
        4,
        meets_n15=True,
        file_suffix="bbbb",
    )
    # Ineligible flows (meets_n15=False) must contribute 0
    _write_flows_parquet(
        tmp_path,
        "contrib_04",
        QosClass.MULTIMEDIA,
        AppPreset.YOUTUBE,
        "contrib_04_youtube_20261208_cccc",
        6,
        meets_n15=False,
        file_suffix="cccc",
    )

    report = compute_contributor_progress(tmp_path, "contrib_04")
    mm_cls = next(c for c in report.classes if c.qos_class == QosClass.MULTIMEDIA)
    yt_app = next(a for a in mm_cls.apps if a.app_preset == AppPreset.YOUTUBE)
    assert yt_app.eligible_flows == 12
    assert mm_cls.eligible_flows == 12
    assert not mm_cls.is_done
    assert not report.all_done


def test_sub_quotas_no_netflix_and_all_done_70_70_70(tmp_path: Path) -> None:
    # Fill Real-Time: 14 each across all 5 apps (7 video + 7 audio-only) = 70
    rt_apps = [
        AppPreset.GOOGLE_MEET,
        AppPreset.MS_TEAMS,
        AppPreset.ZOOM_WEB,
        AppPreset.DISCORD_WEB,
        AppPreset.MESSENGER_CALL,
    ]
    for app_idx, preset in enumerate(rt_apps):
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.REAL_TIME, preset,
            f"contrib_04_{preset.value}_20261208_a{app_idx}01", 7,
            call_mode=CallMode.VIDEO, file_suffix=f"a{app_idx}01",
        )
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.REAL_TIME, preset,
            f"contrib_04_{preset.value}_20261208_a{app_idx}02", 7,
            call_mode=CallMode.AUDIO_ONLY, file_suffix=f"a{app_idx}02",
        )

    # Fill Multimedia under No-Netflix fallback: 35 YouTube + 35 Spotify = 70
    for preset in (AppPreset.YOUTUBE, AppPreset.SPOTIFY):
        for batch in range(4):
            _write_flows_parquet(
                tmp_path, "contrib_04", QosClass.MULTIMEDIA, preset,
                f"contrib_04_{preset.value}_20261208_b{batch}00", 8,
                file_suffix=f"b{batch}00",
            )
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.MULTIMEDIA, preset,
            f"contrib_04_{preset.value}_20261208_b999", 3,
            file_suffix="b999",
        )

    # Fill Bulk: 30 public_downloads + 20 google_drive (10 down / 10 up) + 20 ms_teams_files = 70
    for batch in range(3):
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.BULK, AppPreset.PUBLIC_DOWNLOADS,
            f"contrib_04_public_downloads_20261208_c{batch}00", 8,
            file_suffix=f"c{batch}00",
        )
    _write_flows_parquet(
        tmp_path, "contrib_04", QosClass.BULK, AppPreset.PUBLIC_DOWNLOADS,
        "contrib_04_public_downloads_20261208_c999", 6, file_suffix="c999",
    )
    for preset in (AppPreset.GOOGLE_DRIVE, AppPreset.MS_TEAMS_FILES):
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.BULK, preset,
            f"contrib_04_{preset.value}_20261208_d100", 8,
            fwd_byte_ratio=0.05, file_suffix="d100",
        )
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.BULK, preset,
            f"contrib_04_{preset.value}_20261208_d200", 2,
            fwd_byte_ratio=0.05, file_suffix="d200",
        )
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.BULK, preset,
            f"contrib_04_{preset.value}_20261208_u100", 8,
            fwd_byte_ratio=0.95, file_suffix="u100",
        )
        _write_flows_parquet(
            tmp_path, "contrib_04", QosClass.BULK, preset,
            f"contrib_04_{preset.value}_20261208_u200", 2,
            fwd_byte_ratio=0.95, file_suffix="u200",
        )

    report = compute_contributor_progress(
        tmp_path,
        "contrib_04",
        has_netflix=False,
    )
    assert report.all_done is True

    rt_cls = next(c for c in report.classes if c.qos_class == QosClass.REAL_TIME)
    assert rt_cls.eligible_flows == 70
    meet_app = next(a for a in rt_cls.apps if a.app_preset == AppPreset.GOOGLE_MEET)
    assert meet_app.video_flows == 7
    assert meet_app.audio_only_flows == 7
    assert len(rt_cls.apps) == 5
    assert any(a.app_preset == AppPreset.DISCORD_WEB for a in rt_cls.apps)
    assert any(a.app_preset == AppPreset.MESSENGER_CALL for a in rt_cls.apps)

    mm_cls = next(c for c in report.classes if c.qos_class == QosClass.MULTIMEDIA)
    assert [a.app_preset for a in mm_cls.apps] == [AppPreset.YOUTUBE, AppPreset.SPOTIFY]
    assert mm_cls.apps[0].target_flows == 35

    bulk_cls = next(c for c in report.classes if c.qos_class == QosClass.BULK)
    drive_app = next(a for a in bulk_cls.apps if a.app_preset == AppPreset.GOOGLE_DRIVE)
    assert drive_app.download_flows == 10
    assert drive_app.upload_flows == 10


def test_class_not_done_when_single_app_hits_70_and_other_apps_short(tmp_path: Path) -> None:
    """70 flows from one app must NOT mark the class DONE while sibling apps are at 0."""
    for batch in range(9):
        _write_flows_parquet(
            tmp_path,
            "contrib_04",
            QosClass.BULK,
            AppPreset.PUBLIC_DOWNLOADS,
            f"contrib_04_public_downloads_20261208_e{batch:03d}",
            8,
            file_suffix=f"e{batch:03d}",
        )

    report = compute_contributor_progress(tmp_path, "contrib_04")
    bulk_cls = next(c for c in report.classes if c.qos_class == QosClass.BULK)
    assert bulk_cls.eligible_flows == 72
    assert bulk_cls.is_done is False
    assert report.all_done is False

    buf = StringIO()
    render_status_dashboard(report, console=Console(file=buf, force_terminal=False, width=160))
    rendered: str = buf.getvalue()
    assert "apps short!" in rendered
    assert "google_drive (+20)" in rendered
    assert "ms_teams_files (+20)" in rendered
