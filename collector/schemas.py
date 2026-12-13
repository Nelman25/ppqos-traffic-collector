"""Canonical enums, constants, IP/5-tuple helpers, dataclasses, and Parquet schemas."""

from __future__ import annotations

import ipaddress
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

import pyarrow as pa

if sys.version_info >= (3, 11):
    from enum import StrEnum
else:
    from enum import Enum

    class StrEnum(str, Enum):
        """Python 3.10 compatibility shim for enum.StrEnum."""

        def __str__(self) -> str:
            return str(self.value)


SCHEMA_VERSION: Final[int] = 3
MANIFEST_SCHEMA_VERSION: Final[int] = 2
COLLECTOR_VERSION: Final[str] = "0.1.0"
MAX_PACKETS_PER_FLOW: Final[int] = 100
MIN_E2_QUIC_AWARE_PACKETS: Final[int] = 15
MAX_FLOWS_PER_SESSION_CAP: Final[int] = 8
WIRE_MTU_BYTES: Final[int] = 1500
BACKGROUND_CONGESTION_BYTES: Final[int] = 25 * 1024 * 1024
MIN_TSHARK_VERSION: Final[tuple[int, int, int]] = (4, 2, 0)
TSHARK_AGGREGATOR: Final[str] = "\x1f"
SEED: Final[int] = 42

ProtocolName = Literal["TCP", "UDP"]


class OsName(StrEnum):
    LINUX = "linux"
    WINDOWS = "windows"


class LinkType(StrEnum):
    WIFI = "wifi"
    ETHERNET = "ethernet"
    HOTSPOT = "hotspot"


class QosClass(StrEnum):
    REAL_TIME = "Real-Time-Interactive"
    MULTIMEDIA = "Multimedia-Streaming"
    BULK = "Bulk-Transfer"


class AppPreset(StrEnum):
    IDLE_BASELINE = "idle_baseline"
    GOOGLE_MEET = "google_meet"
    MESSENGER_CALL = "messenger_call"
    MS_TEAMS = "ms_teams"
    ZOOM_WEB = "zoom_web"
    DISCORD_WEB = "discord_web"
    YOUTUBE = "youtube"
    NETFLIX = "netflix"
    SPOTIFY = "spotify"
    PUBLIC_DOWNLOADS = "public_downloads"
    GOOGLE_DRIVE = "google_drive"
    MS_TEAMS_FILES = "ms_teams_files"


class WebrtcTransport(StrEnum):
    NONE = "none"
    UDP = "udp"
    TURN_UDP = "turn_udp"
    TURN_TCP_TLS = "turn_tcp_tls"
    ZOOM_WSS_TCP = "zoom_wss_tcp"


class CallMode(StrEnum):
    NONE = "none"
    VIDEO = "video"
    AUDIO_ONLY = "audio_only"


class QuicHeaderForm(StrEnum):
    NONE = "none"
    LONG = "long"
    SHORT = "short"
    COALESCED = "coalesced"


class Stratum(StrEnum):
    PRIMARY_TARGET = "primary_target"
    ANCILLARY_APP = "ancillary_app"
    IDLE_BACKGROUND = "idle_background"
    UNATTRIBUTED_OTHER = "unattributed_other"


class OracleEvidenceCode(StrEnum):
    RT_WEBRTC_DUMP_UDP_ACTIVE_RTP = "rt_webrtc_dump_udp_active_rtp"
    RT_WEBRTC_DUMP_TURN_UDP = "rt_webrtc_dump_turn_udp"
    RT_WEBRTC_DUMP_TURN_TCP_TLS = "rt_webrtc_dump_turn_tcp_tls"
    RT_ZOOM_DECRYPTED_WSS_BIDIR = "rt_zoom_decrypted_wss_bidir"
    MM_YT_DECRYPTED_VIDEOPLAYBACK = "mm_yt_decrypted_videoplayback"
    MM_NETFLIX_CDN_MEDIA = "mm_netflix_cdn_media"
    MM_SPOTIFY_AUDIO_CDN = "mm_spotify_audio_cdn"
    BULK_CONTENT_DISPOSITION_ATTACHMENT = "bulk_content_disposition_attachment"
    BULK_GDRIVE_UPLOAD_API = "bulk_gdrive_upload_api"
    BULK_ONEDRIVE_UPLOAD_SESSION = "bulk_onedrive_upload_session"
    BULK_PUBLIC_MIRROR_DOWNLOAD = "bulk_public_mirror_download"


PER_CLASS_TARGET: Final[dict[QosClass, int]] = {
    QosClass.REAL_TIME: 70,
    QosClass.MULTIMEDIA: 70,
    QosClass.BULK: 70,
}

PER_APP_TARGET: Final[dict[AppPreset, int]] = {
    AppPreset.GOOGLE_MEET: 14,
    AppPreset.MESSENGER_CALL: 14,
    AppPreset.MS_TEAMS: 14,
    AppPreset.ZOOM_WEB: 14,
    AppPreset.DISCORD_WEB: 14,
    AppPreset.YOUTUBE: 30,
    AppPreset.NETFLIX: 20,
    AppPreset.SPOTIFY: 20,
    AppPreset.PUBLIC_DOWNLOADS: 30,
    AppPreset.GOOGLE_DRIVE: 20,
    AppPreset.MS_TEAMS_FILES: 20,
}

PER_APP_TARGET_NO_NETFLIX: Final[dict[AppPreset, int]] = {
    **PER_APP_TARGET,
    AppPreset.YOUTUBE: 35,
    AppPreset.NETFLIX: 0,
    AppPreset.SPOTIFY: 35,
}

APP_PRESET_TO_QOS_CLASS: Final[dict[AppPreset, QosClass]] = {
    AppPreset.GOOGLE_MEET: QosClass.REAL_TIME,
    AppPreset.MESSENGER_CALL: QosClass.REAL_TIME,
    AppPreset.MS_TEAMS: QosClass.REAL_TIME,
    AppPreset.ZOOM_WEB: QosClass.REAL_TIME,
    AppPreset.DISCORD_WEB: QosClass.REAL_TIME,
    AppPreset.YOUTUBE: QosClass.MULTIMEDIA,
    AppPreset.NETFLIX: QosClass.MULTIMEDIA,
    AppPreset.SPOTIFY: QosClass.MULTIMEDIA,
    AppPreset.PUBLIC_DOWNLOADS: QosClass.BULK,
    AppPreset.GOOGLE_DRIVE: QosClass.BULK,
    AppPreset.MS_TEAMS_FILES: QosClass.BULK,
}

FLOWS_PARQUET_COLUMNS: Final[tuple[str, ...]] = (
    "flow_hash",
    "session_id",
    "contributor_alias",
    "isp_tag",
    "network_group_tag",
    "os",
    "browser",
    "app_preset",
    "qos_class",
    "protocol",
    "webrtc_transport",
    "call_mode",
    "ip_version",
    "tcp_syn_initiated",
    "initiator_is_client",
    "had_clock_jitter",
    "rfc7983_crosscheck_pass",
    "total_packets",
    "total_ip_bytes",
    "total_l4_payload_bytes",
    "duration_s",
    "fwd_byte_ratio",
    "e2_quic_aware_packets",
    "meets_n15_quota",
    "oracle_evidence_code",
    "offload_clean",
)

PACKETS100_PARQUET_COLUMNS: Final[tuple[str, ...]] = (
    "flow_hash",
    "pkt_idx",
    "delta_t_us",
    "direction",
    "l4_payload_len",
    "ip_len",
    "tcp_flags",
    "is_zero_payload",
    "tls_record_mask",
    "first_tls_record_type",
    "has_tls_handshake_type",
    "is_stun",
    "is_dtls_handshake",
    "quic_header_form",
)

FLOWS_PARQUET_SCHEMA: Final[pa.Schema] = pa.schema(
    [
        pa.field("flow_hash", pa.string(), nullable=False),
        pa.field("session_id", pa.string(), nullable=False),
        pa.field("contributor_alias", pa.string(), nullable=False),
        pa.field("isp_tag", pa.string(), nullable=False),
        pa.field("network_group_tag", pa.string(), nullable=False),
        pa.field("os", pa.string(), nullable=False),
        pa.field("browser", pa.string(), nullable=False),
        pa.field("app_preset", pa.string(), nullable=False),
        pa.field("qos_class", pa.string(), nullable=False),
        pa.field("protocol", pa.string(), nullable=False),
        pa.field("webrtc_transport", pa.string(), nullable=False),
        pa.field("call_mode", pa.string(), nullable=False),
        pa.field("ip_version", pa.int8(), nullable=False),
        pa.field("tcp_syn_initiated", pa.bool_(), nullable=False),
        pa.field("initiator_is_client", pa.bool_(), nullable=False),
        pa.field("had_clock_jitter", pa.bool_(), nullable=False),
        pa.field("rfc7983_crosscheck_pass", pa.bool_(), nullable=False),
        pa.field("total_packets", pa.int32(), nullable=False),
        pa.field("total_ip_bytes", pa.int64(), nullable=False),
        pa.field("total_l4_payload_bytes", pa.int64(), nullable=False),
        pa.field("duration_s", pa.float64(), nullable=False),
        pa.field("fwd_byte_ratio", pa.float32(), nullable=False),
        pa.field("e2_quic_aware_packets", pa.int16(), nullable=False),
        pa.field("meets_n15_quota", pa.bool_(), nullable=False),
        pa.field("oracle_evidence_code", pa.string(), nullable=False),
        pa.field("offload_clean", pa.bool_(), nullable=False),
    ]
)

PACKETS100_PARQUET_SCHEMA: Final[pa.Schema] = pa.schema(
    [
        pa.field("flow_hash", pa.string(), nullable=False),
        pa.field("pkt_idx", pa.int16(), nullable=False),
        pa.field("delta_t_us", pa.int64(), nullable=False),
        pa.field("direction", pa.int8(), nullable=False),
        pa.field("l4_payload_len", pa.int32(), nullable=False),
        pa.field("ip_len", pa.int32(), nullable=False),
        pa.field("tcp_flags", pa.int16(), nullable=False),
        pa.field("is_zero_payload", pa.bool_(), nullable=False),
        pa.field("tls_record_mask", pa.uint8(), nullable=False),
        pa.field("first_tls_record_type", pa.int8(), nullable=False),
        pa.field("has_tls_handshake_type", pa.bool_(), nullable=False),
        pa.field("is_stun", pa.bool_(), nullable=False),
        pa.field("is_dtls_handshake", pa.bool_(), nullable=False),
        pa.field("quic_header_form", pa.string(), nullable=False),
    ]
)


def normalize_ip(ip_str: str) -> str:
    """Normalize an IPv4 or IPv6 literal to canonical compressed representation.

    Strips optional OS interface scope suffixes (e.g. Windows ``fe80::1%12``) so
    local adapter addresses match wire-level ``tshark`` IPv6 literals.
    """
    cleaned: str = ip_str.strip().split("%", 1)[0]
    return ipaddress.ip_address(cleaned).compressed


def is_excluded_ip(
    ip_str: str,
    subnet_broadcasts: frozenset[str] = frozenset(),
    *,
    exclude_private: bool = True,
) -> bool:
    """Return True if an IP should be excluded as non-routable/broadcast/local.

    Never uses ``ip_str.endswith('.255')``, preserving valid public CDN IPs inside
    ``/20``-``/23`` address blocks.
    """
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True

    norm: str = addr.compressed
    if norm == "255.255.255.255" or norm in subnet_broadcasts:
        return True
    if addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified:
        return True
    if exclude_private and addr.is_private:
        return True
    return False


@dataclass(frozen=True)
class FlowKey:
    """Client-anchored canonical 5-tuple identifier."""

    protocol: ProtocolName
    client_ip: str
    client_port: int
    remote_ip: str
    remote_port: int

    def canonical_bytes(self) -> bytes:
        """Return deterministic UTF-8 bytes for salted flow hashing."""
        client_norm: str = normalize_ip(self.client_ip)
        remote_norm: str = normalize_ip(self.remote_ip)
        raw: str = f"{self.protocol}|{client_norm}|{self.client_port}|{remote_norm}|{self.remote_port}"
        return raw.encode("utf-8")


@dataclass(frozen=True)
class ComponentRecord:
    """State receipt for a single installed or detected tool/directory."""

    name: str
    preexisting: bool
    installed_by_collector: bool
    installer: str | None = None
    package_id: str | None = None
    path: str | None = None
    uninstaller_path: str | None = None


@dataclass(frozen=True)
class ContributorProfile:
    """Contributor metadata recorded once during setup."""

    contributor_alias: str
    browser: str
    browser_binary: str
    isp_tag: str
    network_group_tag: str
    link_type: LinkType
    has_netflix: bool = True
    chrome_binary: str | None = None

    @property
    def display_browser(self) -> str:
        """Human-readable browser summary for status banners."""
        return "firefox+chrome" if self.chrome_binary else self.browser


@dataclass(frozen=True)
class NicOffloadSnapshot:
    """Original NIC offload configuration captured before modification."""

    adapter_name: str
    flags: dict[str, str]
    interface_guid: str | None = None


@dataclass(frozen=True)
class InstallManifest:
    """Reversible installation state receipt stored in install_manifest.json."""

    schema_version: int
    os: OsName
    created_utc: str
    contributor_profile: ContributorProfile
    components: dict[str, ComponentRecord]
    nic_offloads_original: NicOffloadSnapshot
    drm_initialized: bool = False


@dataclass(frozen=True)
class OffloadState:
    """Live NIC offload state with modifiable vs fixed flag tracking."""

    adapter_name: str
    flags: dict[str, str]
    fixed_flags: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class ActiveInterface:
    """Resolved active default-route network interface."""

    name: str
    local_ips: frozenset[str]
    subnet_broadcasts: frozenset[str] = field(default_factory=frozenset)
    interface_guid: str | None = None
    npcap_device: str | None = None


@dataclass(frozen=True)
class HygieneReport:
    """Summary of crash-recovery actions performed by the Startup Hygiene Sweeper."""

    killed_pids: tuple[int, ...] = ()
    removed_staging_dirs: tuple[Path, ...] = ()
    removed_download_files: tuple[Path, ...] = ()
    restored_dirty_offloads: bool = False


@dataclass(frozen=True)
class PacketRecord:
    """Blind wire-level metadata for a single packet within a flow."""

    pkt_idx: int
    delta_t_us: int
    direction: int
    l4_payload_len: int
    ip_len: int
    tcp_flags: int
    is_zero_payload: bool
    tls_record_mask: int
    first_tls_record_type: int
    has_tls_handshake_type: bool
    is_stun: bool
    is_dtls_handshake: bool
    quic_header_form: QuicHeaderForm


@dataclass(frozen=True)
class BlindFlow:
    """Blind wire-level summary + first 100 packets for a single flow."""

    key: FlowKey
    ip_version: int
    tcp_syn_initiated: bool
    initiator_is_client: bool
    had_clock_jitter: bool
    total_packets: int
    fwd_packets: int
    rev_packets: int
    total_ip_bytes: int
    total_l4_payload_bytes: int
    fwd_l4_payload_bytes: int
    rev_l4_payload_bytes: int
    duration_s: float
    fwd_byte_ratio: float
    max_ip_len: int
    has_ip_fragment: bool
    offload_clean: bool
    e2_quic_aware_packets: int
    meets_n15_quota: bool
    packets: tuple[PacketRecord, ...]


@dataclass(frozen=True)
class BlindExtractionResult:
    """Output of collector/extractor.py with zero Oracle inputs."""

    flows: dict[FlowKey, BlindFlow]
    rejected_jumbo_flows_count: int
    rejected_fragmented_flows_count: int
    tshark_truncated_salvaged: bool = False


@dataclass(frozen=True)
class WebrtcIceMatch:
    """Parsed nominated/active ICE pair from Firefox about:webrtc HTML."""

    is_relay: bool
    remote_ip: str | None
    remote_port: int | None
    turn_url: str | None
    local_port: int | None
    transport_proto: ProtocolName
    bytes_sent: int
    bytes_received: int
    turn_urls: tuple[str, ...] = ()


@dataclass(frozen=True)
class OracleFlowGrade:
    """Ground-truth verdict assigned by Offline Oracle v2 to a single 5-tuple."""

    key: FlowKey
    stratum: Stratum
    qos_class: QosClass | None
    webrtc_transport: WebrtcTransport
    oracle_evidence_code: OracleEvidenceCode | None
    rfc7983_crosscheck_pass: bool = False


@dataclass(frozen=True)
class OracleGradingResult:
    """Full Offline Oracle v2 grading output for a single capture session."""

    grades: dict[FlowKey, OracleFlowGrade]
    stratum_counts: dict[str, int]
    background_congestion_detected: bool
    max_unattributed_bytes: int
    void_reason: str | None = None


@dataclass(frozen=True)
class ExportedSessionReceipt:
    """Receipt returned after an atomic, PII-verified session export."""

    session_id: str
    qos_class: QosClass
    app_preset: AppPreset
    flows_parquet_path: Path
    packets_parquet_path: Path
    summary_json_path: Path
    exported_flow_count: int
    eligible_flow_count: int
    background_congestion_detected: bool
    file_sha256: dict[str, str]


@dataclass(frozen=True)
class AppProgress:
    """Per-app progress counts with sub-quota breakdowns."""

    app_preset: AppPreset
    qos_class: QosClass
    eligible_flows: int
    target_flows: int
    video_flows: int = 0
    audio_only_flows: int = 0
    download_flows: int = 0
    upload_flows: int = 0


@dataclass(frozen=True)
class ClassProgress:
    """Per-QoS-class progress summary."""

    qos_class: QosClass
    eligible_flows: int
    target_flows: int
    apps: tuple[AppProgress, ...]

    @property
    def is_done(self) -> bool:
        return self.eligible_flows >= self.target_flows and all(
            app.eligible_flows >= app.target_flows for app in self.apps
        )


@dataclass(frozen=True)
class ProgressReport:
    """Complete contributor progress dashboard state."""

    contributor_alias: str
    network_group_tag: str
    os: str
    browser: str
    idle_baseline_cached: bool
    has_netflix: bool
    classes: tuple[ClassProgress, ...]
    exports_dir: Path

    @property
    def all_done(self) -> bool:
        return all(item.is_done for item in self.classes)
