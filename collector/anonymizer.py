"""Salted flow hashing, allowlist-first PII audit gate, and atomic Parquet export."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from collector.manifest import validate_contributor_alias, validate_slug
from collector.schemas import (
    COLLECTOR_VERSION,
    FLOWS_PARQUET_COLUMNS,
    FLOWS_PARQUET_SCHEMA,
    PACKETS100_PARQUET_COLUMNS,
    PACKETS100_PARQUET_SCHEMA,
    SCHEMA_VERSION,
    AppPreset,
    BlindExtractionResult,
    BlindFlow,
    CallMode,
    ContributorProfile,
    ExportedSessionReceipt,
    FlowKey,
    LinkType,
    OracleEvidenceCode,
    OracleFlowGrade,
    OracleGradingResult,
    OsName,
    QosClass,
    QuicHeaderForm,
    Stratum,
    WebrtcTransport,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

FLOW_HASH_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{16}$")
SESSION_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"^contrib_\d{2,3}_[a-z0-9_]+_\d{8}_[0-9a-f]{4}$"
)
CAPTURE_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

IPV4_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
)
URL_OR_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:https?://|/videoplayback|/download|/upload/|C:[\\/]Users[\\/]|/home/|/Users/)",
    re.IGNORECASE,
)
TLS_KEYLOG_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET"
    r"|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET"
    r"|CLIENT_EARLY_TRAFFIC_SECRET)\b"
)
LONG_HEX_RE: Final[re.Pattern[str]] = re.compile(r"\b[0-9a-fA-F]{32,}\b")
EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
MAC_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")

ALLOWED_OS: Final[frozenset[str]] = frozenset(item.value for item in OsName)
ALLOWED_BROWSER: Final[frozenset[str]] = frozenset({"firefox", "chrome"})
ALLOWED_LINK_TYPES: Final[frozenset[str]] = frozenset(item.value for item in LinkType)
ALLOWED_APP_PRESETS: Final[frozenset[str]] = frozenset(
    item.value for item in AppPreset if item != AppPreset.IDLE_BASELINE
)
ALLOWED_QOS_CLASSES: Final[frozenset[str]] = frozenset(item.value for item in QosClass)
ALLOWED_PROTOCOLS: Final[frozenset[str]] = frozenset({"TCP", "UDP"})
ALLOWED_WEBRTC_TRANSPORTS: Final[frozenset[str]] = frozenset(
    item.value for item in WebrtcTransport
)
ALLOWED_CALL_MODES: Final[frozenset[str]] = frozenset(item.value for item in CallMode)
ALLOWED_QUIC_FORMS: Final[frozenset[str]] = frozenset(item.value for item in QuicHeaderForm)
ALLOWED_EVIDENCE_CODES: Final[frozenset[str]] = frozenset(
    item.value for item in OracleEvidenceCode
)


class PiiAuditError(RuntimeError):
    """Raised when Stage 1 allowlist or Stage 2 denylist PII checks fail."""


class ExportError(RuntimeError):
    """Raised when a capture session cannot be exported cleanly."""


def build_session_id(
    contributor_alias: str,
    app_preset: AppPreset,
    capture_date_utc: str,
) -> str:
    """Build a clock-free session ID: ``<contrib_XX>_<preset>_<YYYYMMDD>_<4hex>``."""
    alias: str = validate_contributor_alias(contributor_alias)
    if not CAPTURE_DATE_RE.fullmatch(capture_date_utc):
        raise ValueError(f"capture_date_utc must be YYYY-MM-DD, got {capture_date_utc!r}")
    compact_date: str = capture_date_utc.replace("-", "")
    suffix: str = secrets.token_hex(2)
    return f"{alias}_{app_preset.value}_{compact_date}_{suffix}"


def session_file_prefix(session_id: str, contributor_alias: str) -> str:
    """Return filename prefix ``<app_preset>_<YYYYMMDD>_<4hex>`` from session_id."""
    expected_prefix: str = f"{contributor_alias}_"
    if not session_id.startswith(expected_prefix):
        raise ValueError(f"session_id {session_id!r} does not start with {expected_prefix!r}")
    return session_id[len(expected_prefix) :]


def compute_file_sha256(path: Path) -> str:
    """Return lowercase hexadecimal SHA-256 digest for a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_flow_key(salt: bytes, key: FlowKey) -> str:
    """Return irreversible 16-hex-char flow_hash using a per-session 32-byte salt."""
    if len(salt) != 32:
        raise ValueError("Per-session flow-hash salt must be exactly 32 bytes.")
    return hashlib.sha256(salt + key.canonical_bytes()).hexdigest()[:16]


def _check_allowlist_series(
    series: pd.Series[Any],
    allowed: frozenset[str],
    col_name: str,
    violations: list[str],
) -> None:
    """Validate that all values in a string Series are non-null and belong to a closed enum."""
    if bool(series.isna().any()):
        violations.append(f"Stage 1 null value detected in non-nullable column {col_name}")
    bad_vals: list[str] = [str(v) for v in series.dropna().unique() if str(v) not in allowed]
    if bad_vals:
        violations.append(f"Stage 1 allowlist failure in {col_name}: unexpected values {bad_vals}")


def _check_regex_series(
    series: pd.Series[Any],
    pattern: re.Pattern[str],
    col_name: str,
    violations: list[str],
) -> None:
    """Validate that all values in a string Series are non-null and match a strict regex."""
    if bool(series.isna().any()):
        violations.append(f"Stage 1 null value detected in non-nullable column {col_name}")
    for value in series.dropna().unique():
        text: str = str(value)
        if not pattern.fullmatch(text):
            violations.append(f"Stage 1 regex failure in {col_name}: invalid value {text!r}")
            break


def _scan_stage1_summary(summary_obj: dict[str, object], violations: list[str]) -> None:
    """Validate Stage 1 closed enums and regex formats on summary_obj."""
    try:
        validate_contributor_alias(str(summary_obj.get("contributor_alias", "")))
    except ValueError as exc:
        violations.append(f"Stage 1 summary contributor_alias invalid: {exc}")

    session_id_raw: str = str(summary_obj.get("session_id", ""))
    if not SESSION_ID_RE.fullmatch(session_id_raw):
        violations.append(f"Stage 1 summary session_id invalid: {session_id_raw!r}")

    for slug_field in ("isp_tag", "network_group_tag"):
        try:
            validate_slug(str(summary_obj.get(slug_field, "")), slug_field)
        except ValueError as exc:
            violations.append(f"Stage 1 summary {slug_field} invalid: {exc}")

    summary_enums: tuple[tuple[str, frozenset[str]], ...] = (
        ("os", ALLOWED_OS),
        ("browser", ALLOWED_BROWSER),
        ("link_type", ALLOWED_LINK_TYPES),
        ("app_preset", ALLOWED_APP_PRESETS),
        ("expected_qos_class", ALLOWED_QOS_CLASSES),
        ("call_mode", ALLOWED_CALL_MODES),
    )
    for field_name, allowed_set in summary_enums:
        if str(summary_obj.get(field_name, "")) not in allowed_set:
            violations.append(f"Stage 1 summary {field_name} invalid: {summary_obj.get(field_name)!r}")

    date_raw: str = str(summary_obj.get("capture_date_utc", ""))
    if not CAPTURE_DATE_RE.fullmatch(date_raw):
        violations.append(f"Stage 1 summary capture_date_utc invalid: {date_raw!r}")


def _scan_stage1_allowlists(
    summary_obj: dict[str, object],
    flows_df: pd.DataFrame,
    packets_df: pd.DataFrame,
    violations: list[str],
) -> None:
    """Run Stage 1 strict schema and closed-enum allowlist checks."""
    if tuple(flows_df.columns) != FLOWS_PARQUET_COLUMNS:
        violations.append(f"Stage 1 schema mismatch in flows_df: got {list(flows_df.columns)}")
        return
    if tuple(packets_df.columns) != PACKETS100_PARQUET_COLUMNS:
        violations.append(f"Stage 1 schema mismatch in packets_df: got {list(packets_df.columns)}")
        return

    _scan_stage1_summary(summary_obj, violations)
    _check_regex_series(flows_df["flow_hash"], FLOW_HASH_RE, "flows.flow_hash", violations)
    _check_regex_series(packets_df["flow_hash"], FLOW_HASH_RE, "packets.flow_hash", violations)
    _check_regex_series(flows_df["session_id"], SESSION_ID_RE, "flows.session_id", violations)

    for alias_val in flows_df["contributor_alias"].unique():
        try:
            validate_contributor_alias(str(alias_val))
        except ValueError as exc:
            violations.append(f"Stage 1 flows.contributor_alias invalid: {exc}")
            break
    for slug_col in ("isp_tag", "network_group_tag"):
        for slug_val in flows_df[slug_col].unique():
            try:
                validate_slug(str(slug_val), slug_col)
            except ValueError as exc:
                violations.append(f"Stage 1 flows.{slug_col} invalid: {exc}")
                break

    frame_enums: tuple[tuple[pd.DataFrame, str, frozenset[str], str], ...] = (
        (flows_df, "os", ALLOWED_OS, "flows.os"),
        (flows_df, "browser", ALLOWED_BROWSER, "flows.browser"),
        (flows_df, "app_preset", ALLOWED_APP_PRESETS, "flows.app_preset"),
        (flows_df, "qos_class", ALLOWED_QOS_CLASSES, "flows.qos_class"),
        (flows_df, "protocol", ALLOWED_PROTOCOLS, "flows.protocol"),
        (flows_df, "webrtc_transport", ALLOWED_WEBRTC_TRANSPORTS, "flows.webrtc_transport"),
        (flows_df, "call_mode", ALLOWED_CALL_MODES, "flows.call_mode"),
        (flows_df, "oracle_evidence_code", ALLOWED_EVIDENCE_CODES, "flows.oracle_evidence_code"),
        (packets_df, "quic_header_form", ALLOWED_QUIC_FORMS, "packets.quic_header_form"),
    )
    for df, col, allowed_set, label in frame_enums:
        _check_allowlist_series(df[col], allowed_set, label, violations)


def _iter_strings_from_obj(obj: Any, path_prefix: str = "") -> Iterable[tuple[str, str]]:
    """Yield (field_path, string_value) recursively from nested JSON-compatible structures."""
    if isinstance(obj, str):
        yield (path_prefix, obj)
    elif isinstance(obj, dict):
        for key, value in obj.items():
            next_prefix: str = f"{path_prefix}.{key}" if path_prefix else str(key)
            yield from _iter_strings_from_obj(value, next_prefix)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            yield from _iter_strings_from_obj(item, f"{path_prefix}[{idx}]")


def _scan_text_for_denylist_pii(
    location: str,
    text: str,
    *,
    allow_sha256_hex: bool,
    violations: list[str],
) -> None:
    """Scan a single string value against Stage 2 hardened PII denylist patterns."""
    for match in IPV4_CANDIDATE_RE.finditer(text):
        candidate: str = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        violations.append(f"Stage 2 IPv4 literal detected in {location}: {candidate!r}")

    for match in IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        violations.append(f"Stage 2 IPv6 literal detected in {location}: {candidate!r}")

    if URL_OR_PATH_RE.search(text):
        violations.append(f"Stage 2 URL or OS home path detected in {location}")
    if TLS_KEYLOG_RE.search(text):
        violations.append(f"Stage 2 TLS keylog token detected in {location}")
    if EMAIL_RE.search(text):
        violations.append(f"Stage 2 email address detected in {location}")
    if MAC_RE.search(text):
        violations.append(f"Stage 2 MAC address detected in {location}")

    if LONG_HEX_RE.search(text):
        if not (allow_sha256_hex and SHA256_RE.fullmatch(text)):
            violations.append(f"Stage 2 unexpected >=32-char hex token in {location}")


def scan_for_pii(
    summary_obj: dict[str, object],
    flows_df: pd.DataFrame,
    packets_df: pd.DataFrame,
) -> list[str]:
    """Run two-stage (allowlist-first + hardened denylist) PII audit gate."""
    violations: list[str] = []
    _scan_stage1_allowlists(summary_obj, flows_df, packets_df, violations)

    for loc, text in _iter_strings_from_obj(summary_obj, "summary"):
        allow_sha: bool = loc.startswith("summary.file_sha256.")
        _scan_text_for_denylist_pii(loc, text, allow_sha256_hex=allow_sha, violations=violations)

    for df_name, frame in (("flows", flows_df), ("packets", packets_df)):
        for col in frame.columns:
            if pd.api.types.is_string_dtype(frame[col]) or frame[col].dtype == object:
                for val in frame[col].dropna().unique():
                    _scan_text_for_denylist_pii(
                        f"{df_name}.{col}",
                        str(val),
                        allow_sha256_hex=False,
                        violations=violations,
                    )

    return violations


def delete_path_with_retry(
    path: Path,
    retries: int = 5,
    base_delay_s: float = 0.25,
) -> None:
    """Delete a file or directory with retry backoff (handles Windows WinError 32)."""
    if not path.exists():
        return

    for attempt in range(retries):
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
            return
        except PermissionError:
            if attempt == retries - 1:
                raise
            time.sleep(base_delay_s * (attempt + 1))


def _build_flow_row(
    *,
    fhash: str,
    session_id: str,
    profile: ContributorProfile,
    os_name: OsName,
    browser_name: str,
    app_preset: AppPreset,
    expected_qos_class: QosClass,
    call_mode: CallMode,
    blind_flow: BlindFlow,
    grade: OracleFlowGrade,
) -> dict[str, Any]:
    """Serialize one verified BlindFlow + OracleFlowGrade into a flows_df row."""
    if grade.oracle_evidence_code is None:
        raise ExportError("Primary target flow is missing oracle_evidence_code.")
    return {
        "flow_hash": fhash,
        "session_id": session_id,
        "contributor_alias": profile.contributor_alias,
        "isp_tag": profile.isp_tag,
        "network_group_tag": profile.network_group_tag,
        "os": os_name.value,
        "browser": browser_name,
        "app_preset": app_preset.value,
        "qos_class": expected_qos_class.value,
        "protocol": blind_flow.key.protocol,
        "webrtc_transport": grade.webrtc_transport.value,
        "call_mode": call_mode.value,
        "ip_version": blind_flow.ip_version,
        "tcp_syn_initiated": blind_flow.tcp_syn_initiated,
        "initiator_is_client": blind_flow.initiator_is_client,
        "had_clock_jitter": blind_flow.had_clock_jitter,
        "rfc7983_crosscheck_pass": grade.rfc7983_crosscheck_pass,
        "total_packets": blind_flow.total_packets,
        "total_ip_bytes": blind_flow.total_ip_bytes,
        "total_l4_payload_bytes": blind_flow.total_l4_payload_bytes,
        "duration_s": float(blind_flow.duration_s),
        "fwd_byte_ratio": float(blind_flow.fwd_byte_ratio),
        "e2_quic_aware_packets": blind_flow.e2_quic_aware_packets,
        "meets_n15_quota": blind_flow.meets_n15_quota,
        "oracle_evidence_code": grade.oracle_evidence_code.value,
        "offload_clean": blind_flow.offload_clean,
    }


def _build_export_frames(
    session_id: str,
    profile: ContributorProfile,
    os_name: OsName,
    browser_name: str,
    app_preset: AppPreset,
    expected_qos_class: QosClass,
    call_mode: CallMode,
    eligible_pairs: list[tuple[BlindFlow, OracleFlowGrade]],
    salt: bytes,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Construct exact flows_df and packets_df DataFrames for verified primary flows."""
    flow_rows: list[dict[str, Any]] = []
    packet_rows: list[dict[str, Any]] = []
    for blind_flow, grade in eligible_pairs:
        fhash: str = hash_flow_key(salt, blind_flow.key)
        flow_rows.append(
            _build_flow_row(
                fhash=fhash,
                session_id=session_id,
                profile=profile,
                os_name=os_name,
                browser_name=browser_name,
                app_preset=app_preset,
                expected_qos_class=expected_qos_class,
                call_mode=call_mode,
                blind_flow=blind_flow,
                grade=grade,
            )
        )
        for pkt in blind_flow.packets:
            packet_rows.append(
                {
                    "flow_hash": fhash,
                    "pkt_idx": pkt.pkt_idx,
                    "delta_t_us": pkt.delta_t_us,
                    "direction": pkt.direction,
                    "l4_payload_len": pkt.l4_payload_len,
                    "ip_len": pkt.ip_len,
                    "tcp_flags": pkt.tcp_flags,
                    "is_zero_payload": pkt.is_zero_payload,
                    "tls_record_mask": pkt.tls_record_mask,
                    "first_tls_record_type": pkt.first_tls_record_type,
                    "has_tls_handshake_type": pkt.has_tls_handshake_type,
                    "is_stun": pkt.is_stun,
                    "is_dtls_handshake": pkt.is_dtls_handshake,
                    "quic_header_form": pkt.quic_header_form.value,
                }
            )
    return (
        pd.DataFrame(flow_rows, columns=list(FLOWS_PARQUET_COLUMNS)),
        pd.DataFrame(packet_rows, columns=list(PACKETS100_PARQUET_COLUMNS)),
    )


def _verify_parquet_readback(path: Path, expected_schema: pa.Schema) -> None:
    """Re-read a staged Parquet file to confirm readability and exact Arrow schema."""
    table = pq.read_table(path)
    if table.schema.names != expected_schema.names:
        raise ExportError(f"Parquet column mismatch in {path}: {table.schema.names}")
    for field_idx, expected_field in enumerate(expected_schema):
        actual_field = table.schema.field(field_idx)
        if actual_field.type != expected_field.type:
            raise ExportError(
                f"Parquet dtype mismatch for {expected_field.name} in {path}: "
                f"got {actual_field.type}, expected {expected_field.type}"
            )


def _select_exportable_flows(
    blind_result: BlindExtractionResult,
    oracle_result: OracleGradingResult,
    expected_qos_class: QosClass,
) -> list[tuple[BlindFlow, OracleFlowGrade]]:
    """Select verified primary_target flows matching expected_qos_class and offload_clean."""
    selected: list[tuple[BlindFlow, OracleFlowGrade]] = []
    for key, grade in oracle_result.grades.items():
        if grade.stratum != Stratum.PRIMARY_TARGET:
            continue
        if grade.qos_class != expected_qos_class:
            continue
        blind_flow: BlindFlow | None = blind_result.flows.get(key)
        if blind_flow is None or not blind_flow.offload_clean:
            continue
        selected.append((blind_flow, grade))
    return selected


def _validate_and_select_flows(
    blind_result: BlindExtractionResult,
    oracle_result: OracleGradingResult,
    expected_qos_class: QosClass,
) -> tuple[list[tuple[BlindFlow, OracleFlowGrade]], int]:
    """Select exportable primary flows and raise ExportError with diagnostics if 0 eligible."""
    selected: list[tuple[BlindFlow, OracleFlowGrade]] = _select_exportable_flows(
        blind_result, oracle_result, expected_qos_class
    )
    eligible_count: int = sum(1 for flow, _ in selected if flow.meets_n15_quota)
    if eligible_count == 0:
        if selected:
            max_e2: int = max(f.e2_quic_aware_packets for f, _ in selected)
            bad_offload: int = sum(1 for f, _ in selected if not f.offload_clean)
            bad_syn: int = sum(1 for f, _ in selected if not f.tcp_syn_initiated)
            diag: str = (
                f" [matched_primary={len(selected)}, max_e2={max_e2}, "
                f"failed_offload={bad_offload}, failed_syn={bad_syn}]"
            )
        else:
            diag = f" [matched_primary=0, total_flows={len(blind_result.flows)}]"
        raise ExportError(
            "0 eligible primary_target flows (>= 15 E2_quic_aware packets, offload_clean, tcp_syn_initiated)."
            + diag
        )
    return selected, eligible_count


def _build_summary_obj(
    *,
    session_id: str,
    profile: ContributorProfile,
    os_name: OsName,
    browser_name: str,
    app_preset: AppPreset,
    expected_qos_class: QosClass,
    call_mode: CallMode,
    capture_date_utc: str,
    offload_precheck_passed: bool,
    selected_pairs: list[tuple[BlindFlow, OracleFlowGrade]],
    blind_result: BlindExtractionResult,
    oracle_result: OracleGradingResult,
    file_sha256: dict[str, str],
) -> dict[str, object]:
    """Construct the zero-PII session summary JSON object."""
    return {
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "session_id": session_id,
        "contributor_alias": profile.contributor_alias,
        "os": os_name.value,
        "browser": browser_name,
        "isp_tag": profile.isp_tag,
        "network_group_tag": profile.network_group_tag,
        "link_type": profile.link_type.value,
        "app_preset": app_preset.value,
        "expected_qos_class": expected_qos_class.value,
        "call_mode": call_mode.value,
        "capture_date_utc": capture_date_utc,
        "offload_precheck_passed": offload_precheck_passed,
        "max_ip_len_primary_flows": max(flow.max_ip_len for flow, _ in selected_pairs),
        "rejected_jumbo_flows_count": blind_result.rejected_jumbo_flows_count,
        "rejected_fragmented_flows_count": blind_result.rejected_fragmented_flows_count,
        "background_congestion_detected": oracle_result.background_congestion_detected,
        "stratum_counts": dict(oracle_result.stratum_counts),
        "file_sha256": file_sha256,
    }


def _move_staged_files_atomically(pairs: list[tuple[Path, Path]]) -> None:
    """Move all staged artifacts into exports/, rolling back any already-moved files on error."""
    moved: list[Path] = []
    try:
        for src, dst in pairs:
            shutil.move(str(src), str(dst))
            moved.append(dst)
    except OSError as exc:
        for partial in moved:
            partial.unlink(missing_ok=True)
        raise ExportError(f"Failed to move staged export files into exports/: {exc}") from exc


def export_session_atomically(
    *,
    session_id: str,
    profile: ContributorProfile,
    os_name: OsName,
    app_preset: AppPreset,
    expected_qos_class: QosClass,
    call_mode: CallMode,
    capture_date_utc: str,
    offload_precheck_passed: bool,
    blind_result: BlindExtractionResult,
    oracle_result: OracleGradingResult,
    staging_dir: Path,
    exports_root: Path,
    raw_paths_to_delete: list[Path],
    keep_raw: bool = False,
    browser_override: str | None = None,
) -> ExportedSessionReceipt:
    """Hash, PII-audit, checksum, atomically move into exports/, and delete raw files."""
    if oracle_result.void_reason is not None:
        raise ExportError(f"Session voided by Oracle: {oracle_result.void_reason}")
    if not SESSION_ID_RE.fullmatch(session_id):
        raise PiiAuditError(f"Stage 1 session_id format violation: {session_id!r}")

    browser_name: str = (browser_override or profile.browser).strip().lower()
    selected_pairs, eligible_count = _validate_and_select_flows(
        blind_result, oracle_result, expected_qos_class
    )
    staging_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(staging_dir, 0o700)

    flows_df, packets_df = _build_export_frames(
        session_id=session_id,
        profile=profile,
        os_name=os_name,
        browser_name=browser_name,
        app_preset=app_preset,
        expected_qos_class=expected_qos_class,
        call_mode=call_mode,
        eligible_pairs=selected_pairs,
        salt=secrets.token_bytes(32),
    )

    file_prefix: str = session_file_prefix(session_id, profile.contributor_alias)
    staged_flows: Path = staging_dir / f"{file_prefix}_flows.parquet"
    staged_packets: Path = staging_dir / f"{file_prefix}_packets100.parquet"
    staged_summary: Path = staging_dir / f"{file_prefix}_summary.json"

    pq.write_table(pa.Table.from_pandas(flows_df, schema=FLOWS_PARQUET_SCHEMA, preserve_index=False), staged_flows)
    pq.write_table(pa.Table.from_pandas(packets_df, schema=PACKETS100_PARQUET_SCHEMA, preserve_index=False), staged_packets)
    _verify_parquet_readback(staged_flows, FLOWS_PARQUET_SCHEMA)
    _verify_parquet_readback(staged_packets, PACKETS100_PARQUET_SCHEMA)

    file_sha256: dict[str, str] = {
        "flows_parquet": compute_file_sha256(staged_flows),
        "packets100_parquet": compute_file_sha256(staged_packets),
    }
    summary_obj: dict[str, object] = _build_summary_obj(
        session_id=session_id,
        profile=profile,
        os_name=os_name,
        browser_name=browser_name,
        app_preset=app_preset,
        expected_qos_class=expected_qos_class,
        call_mode=call_mode,
        capture_date_utc=capture_date_utc,
        offload_precheck_passed=offload_precheck_passed,
        selected_pairs=selected_pairs,
        blind_result=blind_result,
        oracle_result=oracle_result,
        file_sha256=file_sha256,
    )
    violations: list[str] = scan_for_pii(summary_obj, flows_df, packets_df)
    if violations:
        raise PiiAuditError(f"PII audit failed with {len(violations)} violation(s): {violations}")

    staged_summary.write_text(json.dumps(summary_obj, indent=2) + "\n", encoding="utf-8")
    dest_dir: Path = exports_root / profile.contributor_alias / expected_qos_class.value
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_flows, dest_packets, dest_summary = (
        dest_dir / staged_flows.name,
        dest_dir / staged_packets.name,
        dest_dir / staged_summary.name,
    )
    _move_staged_files_atomically(
        [(staged_flows, dest_flows), (staged_packets, dest_packets), (staged_summary, dest_summary)]
    )
    if not keep_raw:
        for raw_path in raw_paths_to_delete:
            try:
                delete_path_with_retry(raw_path)
            except OSError as exc:
                logger.warning("Could not delete raw path %s immediately: %s", raw_path, exc)

    logger.info("Exported session %s (%d total, %d eligible flows) to %s", session_id, len(selected_pairs), eligible_count, dest_dir)
    return ExportedSessionReceipt(
        session_id=session_id,
        qos_class=expected_qos_class,
        app_preset=app_preset,
        flows_parquet_path=dest_flows,
        packets_parquet_path=dest_packets,
        summary_json_path=dest_summary,
        exported_flow_count=len(selected_pairs),
        eligible_flow_count=eligible_count,
        background_congestion_detected=oracle_result.background_congestion_detected,
        file_sha256=file_sha256,
    )
