"""Acceptance tests for anonymizer Stage 1 allowlists, Stage 2 PII denylist, and atomic export."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from collector.anonymizer import (
    ExportError,
    PiiAuditError,
    build_session_id,
    compute_file_sha256,
    export_session_atomically,
    scan_for_pii,
)
from collector.schemas import (
    FLOWS_PARQUET_COLUMNS,
    PACKETS100_PARQUET_COLUMNS,
    AppPreset,
    BlindExtractionResult,
    BlindFlow,
    CallMode,
    ContributorProfile,
    FlowKey,
    LinkType,
    OracleEvidenceCode,
    OracleFlowGrade,
    OracleGradingResult,
    OsName,
    PacketRecord,
    QosClass,
    QuicHeaderForm,
    Stratum,
    WebrtcTransport,
)


def _sample_profile() -> ContributorProfile:
    return ContributorProfile(
        contributor_alias="contrib_04",
        browser="firefox",
        browser_binary="/usr/bin/firefox",
        isp_tag="pldt_fiber",
        network_group_tag="home_04_pldt",
        link_type=LinkType.WIFI,
    )


def _sample_blind_and_oracle() -> tuple[BlindExtractionResult, OracleGradingResult]:
    key = FlowKey("UDP", "192.168.1.50", 54321, "142.250.199.255", 443)
    packets: tuple[PacketRecord, ...] = tuple(
        PacketRecord(
            pkt_idx=idx,
            delta_t_us=idx * 10_000,
            direction=1 if idx % 3 == 0 else -1,
            l4_payload_len=1200,
            ip_len=1228,
            tcp_flags=0,
            is_zero_payload=False,
            tls_record_mask=0,
            first_tls_record_type=0,
            has_tls_handshake_type=False,
            is_stun=False,
            is_dtls_handshake=False,
            quic_header_form=QuicHeaderForm.SHORT,
        )
        for idx in range(20)
    )
    flow = BlindFlow(
        key=key,
        ip_version=4,
        tcp_syn_initiated=True,
        initiator_is_client=True,
        had_clock_jitter=False,
        total_packets=20,
        fwd_packets=7,
        rev_packets=13,
        total_ip_bytes=20 * 1228,
        total_l4_payload_bytes=20 * 1200,
        fwd_l4_payload_bytes=7 * 1200,
        rev_l4_payload_bytes=13 * 1200,
        duration_s=20.0,
        fwd_byte_ratio=0.35,
        max_ip_len=1228,
        has_ip_fragment=False,
        offload_clean=True,
        e2_quic_aware_packets=20,
        meets_n15_quota=True,
        packets=packets,
    )
    blind = BlindExtractionResult(
        flows={key: flow},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    oracle = OracleGradingResult(
        grades={
            key: OracleFlowGrade(
                key=key,
                stratum=Stratum.PRIMARY_TARGET,
                qos_class=QosClass.MULTIMEDIA,
                webrtc_transport=WebrtcTransport.NONE,
                oracle_evidence_code=OracleEvidenceCode.MM_YT_DECRYPTED_VIDEOPLAYBACK,
                rfc7983_crosscheck_pass=False,
            )
        },
        stratum_counts={
            "primary_target": 1,
            "ancillary_app": 0,
            "idle_background": 0,
            "unattributed_other": 0,
        },
        background_congestion_detected=False,
        max_unattributed_bytes=0,
    )
    return blind, oracle


def _clean_frames_and_summary() -> tuple[dict[str, object], pd.DataFrame, pd.DataFrame]:
    session_id: str = "contrib_04_youtube_20261208_a3f9"
    summary: dict[str, object] = {
        "schema_version": 3,
        "collector_version": "0.1.0",
        "session_id": session_id,
        "contributor_alias": "contrib_04",
        "os": "linux",
        "browser": "firefox",
        "isp_tag": "pldt_fiber",
        "network_group_tag": "home_04_pldt",
        "link_type": "wifi",
        "app_preset": "youtube",
        "expected_qos_class": "Multimedia-Streaming",
        "call_mode": "none",
        "capture_date_utc": "2026-12-08",
        "file_sha256": {
            "flows_parquet": "a" * 64,
            "packets100_parquet": "b" * 64,
        },
    }
    flows_df = pd.DataFrame(
        [
            {
                "flow_hash": "0123456789abcdef",
                "session_id": session_id,
                "contributor_alias": "contrib_04",
                "isp_tag": "pldt_fiber",
                "network_group_tag": "home_04_pldt",
                "os": "linux",
                "browser": "firefox",
                "app_preset": "youtube",
                "qos_class": "Multimedia-Streaming",
                "protocol": "UDP",
                "webrtc_transport": "none",
                "call_mode": "none",
                "ip_version": 4,
                "tcp_syn_initiated": True,
                "initiator_is_client": True,
                "had_clock_jitter": False,
                "rfc7983_crosscheck_pass": False,
                "total_packets": 20,
                "total_ip_bytes": 24000,
                "total_l4_payload_bytes": 23000,
                "duration_s": 20.0,
                "fwd_byte_ratio": 0.35,
                "e2_quic_aware_packets": 20,
                "meets_n15_quota": True,
                "oracle_evidence_code": "mm_yt_decrypted_videoplayback",
                "offload_clean": True,
            }
        ],
        columns=list(FLOWS_PARQUET_COLUMNS),
    )
    packets_df = pd.DataFrame(
        [
            {
                "flow_hash": "0123456789abcdef",
                "pkt_idx": 0,
                "delta_t_us": 0,
                "direction": 1,
                "l4_payload_len": 1200,
                "ip_len": 1228,
                "tcp_flags": 0,
                "is_zero_payload": False,
                "tls_record_mask": 0,
                "first_tls_record_type": 0,
                "has_tls_handshake_type": False,
                "is_stun": False,
                "is_dtls_handshake": False,
                "quic_header_form": "short",
            }
        ],
        columns=list(PACKETS100_PARQUET_COLUMNS),
    )
    return summary, flows_df, packets_df


def test_session_id_has_no_clock_timestamp() -> None:
    sid: str = build_session_id("contrib_04", AppPreset.YOUTUBE, "2026-12-08")
    assert re.fullmatch(r"^contrib_04_youtube_20261208_[0-9a-f]{4}$", sid) is not None


def test_pii_scanner_rejects_ips_secrets_paths_emails_macs_urls_and_allows_times() -> None:
    summary, flows_df, packets_df = _clean_frames_and_summary()
    # Benign clock-like and ratio-like strings must NOT trigger IPv6 false positives
    summary["benign_clock"] = "09:15:00"
    summary["benign_ratio"] = "1:10"
    assert scan_for_pii(summary, flows_df, packets_df) == []

    # Chrome browser tag (used by messenger_call) passes Stage 1 allowlist; unknown browser fails
    chrome_summary: dict[str, object] = {**summary, "browser": "chrome"}
    chrome_flows = flows_df.copy()
    chrome_flows["browser"] = "chrome"
    assert scan_for_pii(chrome_summary, chrome_flows, packets_df) == []
    bad_browser_summary: dict[str, object] = {**summary, "browser": "edge"}
    assert scan_for_pii(bad_browser_summary, flows_df, packets_df)

    bad_samples: list[str] = [
        "172.217.26.225",
        "::1",
        "2001:4860:4860::8888",
        "CLIENT_TRAFFIC_SECRET_0 deadbeef",
        "EXPORTER_SECRET 1234",
        r"C:\Users\alex\Downloads",
        "/home/nelman/traffic.pcap",
        "aa:bb:cc:dd:ee:ff",
        "user@example.com",
        "https://googlevideo.com/videoplayback?id=1",
        "0123456789abcdef0123456789abcdef",
    ]
    for sample in bad_samples:
        mutated_summary: dict[str, object] = dict(summary)
        mutated_summary["leaked_note"] = sample
        violations: list[str] = scan_for_pii(mutated_summary, flows_df, packets_df)
        assert violations, f"Expected PII violation for {sample!r}"


def test_atomic_export_sha256_raw_deletion_and_void_leaves_exports_empty(tmp_path: Path) -> None:
    blind, oracle = _sample_blind_and_oracle()
    profile: ContributorProfile = _sample_profile()
    staging: Path = tmp_path / "staging" / "run1"
    staging.mkdir(parents=True)
    exports_root: Path = tmp_path / "exports"

    raw_pcap: Path = staging / "traffic.pcap"
    raw_keys: Path = staging / "sslkeys.log"
    raw_pcap.write_bytes(b"pcap")
    raw_keys.write_text("CLIENT_TRAFFIC_SECRET_0 aaaa\n", encoding="utf-8")

    sid: str = build_session_id("contrib_04", AppPreset.YOUTUBE, "2026-12-08")
    receipt = export_session_atomically(
        session_id=sid,
        profile=profile,
        os_name=OsName.LINUX,
        app_preset=AppPreset.YOUTUBE,
        expected_qos_class=QosClass.MULTIMEDIA,
        call_mode=CallMode.NONE,
        capture_date_utc="2026-12-08",
        offload_precheck_passed=True,
        blind_result=blind,
        oracle_result=oracle,
        staging_dir=staging,
        exports_root=exports_root,
        raw_paths_to_delete=[raw_pcap, raw_keys],
    )

    assert receipt.flows_parquet_path.is_file()
    assert receipt.packets_parquet_path.is_file()
    assert receipt.summary_json_path.is_file()
    assert not raw_pcap.exists()
    assert not raw_keys.exists()

    summary_disk = json.loads(receipt.summary_json_path.read_text(encoding="utf-8"))
    assert summary_disk["file_sha256"]["flows_parquet"] == compute_file_sha256(
        receipt.flows_parquet_path
    )
    assert summary_disk["file_sha256"]["packets100_parquet"] == compute_file_sha256(
        receipt.packets_parquet_path
    )

    # Now verify a PII failure writes NOTHING into a fresh exports root
    bad_exports: Path = tmp_path / "bad_exports"
    bad_profile = ContributorProfile(
        contributor_alias="contrib_04",
        browser="firefox",
        browser_binary="/usr/bin/firefox",
        isp_tag="pldt_fiber",
        network_group_tag="home_04_pldt",
        link_type=LinkType.WIFI,
    )
    bad_staging: Path = tmp_path / "staging" / "run2"
    bad_staging.mkdir(parents=True)
    with pytest.raises(PiiAuditError):
        # Force a Stage 1 violation by injecting invalid session_id
        export_session_atomically(
            session_id="contrib_04_youtube_https://leak.example.com",
            profile=bad_profile,
            os_name=OsName.LINUX,
            app_preset=AppPreset.YOUTUBE,
            expected_qos_class=QosClass.MULTIMEDIA,
            call_mode=CallMode.NONE,
            capture_date_utc="2026-12-08",
            offload_precheck_passed=True,
            blind_result=blind,
            oracle_result=oracle,
            staging_dir=bad_staging,
            exports_root=bad_exports,
            raw_paths_to_delete=[],
        )
    assert not bad_exports.exists()


def test_stage1_summary_enums_null_rejection_and_forward_slash_windows_path() -> None:
    summary, flows_df, packets_df = _clean_frames_and_summary()
    for field_name, bad_val in (
        ("app_preset", "idle_baseline"),
        ("expected_qos_class", "Unknown-Class"),
        ("call_mode", "screen_share"),
        ("link_type", "satellite"),
        ("capture_date_utc", "2026-12-08T10:00:00Z"),
    ):
        mutated: dict[str, object] = {**summary, field_name: bad_val}
        assert scan_for_pii(mutated, flows_df, packets_df), f"Expected failure for {field_name}={bad_val!r}"

    # Null in non-nullable string column must fail Stage 1 instead of being skipped by dropna()
    null_flows = flows_df.copy()
    null_flows.loc[0, "app_preset"] = None
    assert scan_for_pii(summary, null_flows, packets_df)

    # Forward-slash Windows user path must fail Stage 2
    fwd_slash_summary: dict[str, object] = {**summary, "note": "C:/Users/alex/Downloads/file.bin"}
    assert scan_for_pii(fwd_slash_summary, flows_df, packets_df)


def test_export_zero_eligible_rollback_on_partial_move_and_raw_delete_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blind, oracle = _sample_blind_and_oracle()
    profile = _sample_profile()
    sid = build_session_id("contrib_04", AppPreset.YOUTUBE, "2026-12-08")

    # 1. Zero eligible flows (meets_n15_quota=False) -> ExportError and exports/ stays empty
    only_key = next(iter(blind.flows))
    ineligible_blind = BlindExtractionResult(
        flows={only_key: replace(blind.flows[only_key], meets_n15_quota=False, e2_quic_aware_packets=5)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    zero_exports = tmp_path / "zero_exports"
    with pytest.raises(ExportError, match="0 eligible"):
        export_session_atomically(
            session_id=sid,
            profile=profile,
            os_name=OsName.LINUX,
            app_preset=AppPreset.YOUTUBE,
            expected_qos_class=QosClass.MULTIMEDIA,
            call_mode=CallMode.NONE,
            capture_date_utc="2026-12-08",
            offload_precheck_passed=True,
            blind_result=ineligible_blind,
            oracle_result=oracle,
            staging_dir=tmp_path / "s_zero",
            exports_root=zero_exports,
            raw_paths_to_delete=[],
        )
    assert not zero_exports.exists()

    # 2. Failure on 2nd move rolls back 1st moved file cleanly (no partial exports/)
    import shutil as _shutil

    real_move = _shutil.move
    move_count = {"n": 0}

    def _flaky_move(src: str, dst: str) -> Any:
        move_count["n"] += 1
        if move_count["n"] == 2:
            raise OSError("Simulated disk full on second move")
        return real_move(src, dst)

    monkeypatch.setattr("collector.anonymizer.shutil.move", _flaky_move)
    partial_exports = tmp_path / "partial_exports"
    with pytest.raises(ExportError, match="Failed to move"):
        export_session_atomically(
            session_id=sid,
            profile=profile,
            os_name=OsName.LINUX,
            app_preset=AppPreset.YOUTUBE,
            expected_qos_class=QosClass.MULTIMEDIA,
            call_mode=CallMode.NONE,
            capture_date_utc="2026-12-08",
            offload_precheck_passed=True,
            blind_result=blind,
            oracle_result=oracle,
            staging_dir=tmp_path / "s_partial",
            exports_root=partial_exports,
            raw_paths_to_delete=[],
        )
    dest_dir = partial_exports / "contrib_04" / QosClass.MULTIMEDIA.value
    assert list(dest_dir.iterdir()) == []

    # 3. PermissionError on post-move raw deletion warns cleanly instead of failing export
    monkeypatch.setattr("collector.anonymizer.shutil.move", real_move)
    monkeypatch.setattr(
        "collector.anonymizer.delete_path_with_retry",
        lambda _p: (_ for _ in ()).throw(PermissionError("locked")),
    )
    ok_exports = tmp_path / "ok_exports"
    receipt = export_session_atomically(
        session_id=sid,
        profile=profile,
        os_name=OsName.LINUX,
        app_preset=AppPreset.YOUTUBE,
        expected_qos_class=QosClass.MULTIMEDIA,
        call_mode=CallMode.NONE,
        capture_date_utc="2026-12-08",
        offload_precheck_passed=True,
        blind_result=blind,
        oracle_result=oracle,
        staging_dir=tmp_path / "s_ok",
        exports_root=ok_exports,
        raw_paths_to_delete=[tmp_path / "locked.pcap"],
    )
    assert receipt.flows_parquet_path.is_file()
