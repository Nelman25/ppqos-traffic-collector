"""Offline Oracle v2: dynamic tshark >= 4.2 probe, about:webrtc + TURN, and multi-proof rules."""

from __future__ import annotations

import gzip
import json
import logging
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, urlparse

from collector.extractor import extract_l3_l4_tuple, run_tshark_fields
from collector.schemas import (
    APP_PRESET_TO_QOS_CLASS,
    BACKGROUND_CONGESTION_BYTES,
    TSHARK_AGGREGATOR,
    AppPreset,
    BlindExtractionResult,
    BlindFlow,
    FlowKey,
    OracleEvidenceCode,
    OracleFlowGrade,
    OracleGradingResult,
    ProtocolName,
    QosClass,
    Stratum,
    WebrtcIceMatch,
    WebrtcTransport,
    is_excluded_ip,
    normalize_ip,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

WEBRTC_PRESETS: Final[frozenset[AppPreset]] = frozenset(
    {
        AppPreset.GOOGLE_MEET,
        AppPreset.MESSENGER_CALL,
        AppPreset.MS_TEAMS,
        AppPreset.DISCORD_WEB,
    }
)

SSLKEYLOG_REQUIRED_PRESETS: Final[frozenset[AppPreset]] = frozenset(
    {
        AppPreset.ZOOM_WEB,
        AppPreset.YOUTUBE,
        AppPreset.NETFLIX,
        AppPreset.SPOTIFY,
        AppPreset.PUBLIC_DOWNLOADS,
        AppPreset.GOOGLE_DRIVE,
        AppPreset.MS_TEAMS_FILES,
    }
)

MIN_CALL_DIRECTION_PACKETS: Final[int] = 50
MIN_CALL_DIRECTION_BYTES: Final[int] = 50 * 1024
MIN_CALL_TOTAL_PACKETS: Final[int] = 200
MIN_CALL_DURATION_S: Final[float] = 15.0
MIN_YOUTUBE_DURATION_S: Final[float] = 15.0
MIN_MULTIMEDIA_BYTES: Final[int] = 262_144
MIN_BULK_BYTES: Final[int] = 524_288
MIN_BULK_DOMINANCE: Final[float] = 0.85

DIRECT_HTTP3_FIELDS: Final[tuple[str, ...]] = (
    "http3.headers.authority",
    "http3.headers.path",
    "http3.headers.method",
    "http3.headers.content_type",
    "http3.headers.content_disposition",
)
FALLBACK_HTTP3_FIELDS: Final[tuple[str, ...]] = (
    "http3.header.header.name",
    "http3.headers.header.value",
)
ORACLE_BASE_FIELDS: Final[tuple[str, ...]] = (
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "dns.a",
    "dns.aaaa",
    "tls.handshake.extensions_server_name",
    "http.host",
    "http.request.uri",
    "http.request.method",
    "http.content_type",
    "http.response.line",
    "http.upgrade",
    "http.response.code",
    "http2.headers.authority",
    "http2.headers.path",
    "http2.headers.method",
    "http2.headers.content_type",
    "http2.headers.content_disposition",
    "websocket.opcode",
)

NON_MEDIA_MIME_PREFIXES: Final[tuple[str, ...]] = (
    "application/javascript",
    "application/x-javascript",
    "text/",
    "image/",
    "font/",
    "application/json",
)

BULK_ASSET_UPDATER_SUFFIXES: Final[tuple[str, ...]] = (
    ".gstatic.com",
    "gstatic.com",
    "lh3.googleusercontent.com",
    ".gvt1.com",
    "gvt1.com",
    ".windowsupdate.com",
    "windowsupdate.com",
    "firefox-settings-attachments.cdn.mozilla.net",
)

ONEDRIVE_TEAMS_SUFFIXES: Final[tuple[str, ...]] = (
    ".sharepoint.com",
    "my.microsoftpersonalcontent.com",
    ".files.1drv.com",
    ".storage.live.com",
    ".svc.ms",
    ".blob.core.windows.net",
)

PUBLIC_BULK_EXTENSIONS: Final[tuple[str, ...]] = (
    ".iso",
    ".zip",
    ".tar.gz",
    ".tar.xz",
    ".tar.zst",
    ".7z",
    ".bin",
)

SPOTIFY_AUDIO_HOST_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:audio-[^.]+\.(?:scdn\.co|spotifycdn\.com|spotifycdn\.net)|audio-[^.]*spotify[^.]*\.akamaized\.net)$",
    re.IGNORECASE,
)

IPV4_PORT_RE: Final[re.Pattern[str]] = re.compile(r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})")
IPV6_PORT_RE: Final[re.Pattern[str]] = re.compile(r"\[(?P<ip>[0-9a-fA-F:]+)\]:(?P<port>\d{1,5})")
TURN_URL_RE: Final[re.Pattern[str]] = re.compile(
    r"(turns?:(?:\[[0-9a-fA-F:]+\]|[^\s\)\"<>'\[\],;]+)[^\s\)\"<>'\[\],;]*)",
    re.IGNORECASE,
)
REL_PORT_RE: Final[re.Pattern[str]] = re.compile(r"(?:rel-?port|relatedPort)\s*[:= ]\s*(\d{1,5})", re.IGNORECASE)

_HTTP3_PROBE_CACHE: dict[Path, Http3FieldPlan] = {}


@dataclass(frozen=True)
class Http3FieldPlan:
    """Result of probing tshark -G fields for HTTP/3 and base oracle field availability."""

    use_direct_fields: bool
    fields: tuple[str, ...]
    available_fields: frozenset[str] = field(default_factory=frozenset)


@dataclass
class FlowOracleSignals:
    """Collected decrypted/passive metadata for a single flow 5-tuple."""

    hosts: set[str] = field(default_factory=set)
    sni_hosts: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    content_types: set[str] = field(default_factory=set)
    content_dispositions: set[str] = field(default_factory=set)
    has_decrypted_proof: bool = False
    has_websocket: bool = False


@dataclass
class OraclePcapSignals:
    """Aggregated oracle signals extracted from a PCAP + optional sslkeys.log."""

    flows: dict[FlowKey, FlowOracleSignals] = field(default_factory=dict)
    ip_to_hostnames: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    hostname_to_ips: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))


def probe_tshark_http3_fields(tshark_bin: Path) -> Http3FieldPlan:
    """Probe tshark -G fields once to prefer direct http3.headers.* fields."""
    resolved: Path = tshark_bin.resolve()
    cached: Http3FieldPlan | None = _HTTP3_PROBE_CACHE.get(resolved)
    if cached is not None:
        return cached

    proc: subprocess.CompletedProcess[str] = subprocess.run(
        [str(tshark_bin), "-G", "fields"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    available: set[str] = set()
    for line in proc.stdout.splitlines():
        parts: list[str] = line.split("\t")
        if len(parts) >= 3 and parts[2]:
            available.add(parts[2])

    direct_present: bool = all(name in available for name in DIRECT_HTTP3_FIELDS)
    plan = Http3FieldPlan(
        use_direct_fields=direct_present,
        fields=DIRECT_HTTP3_FIELDS if direct_present else FALLBACK_HTTP3_FIELDS,
        available_fields=frozenset(available),
    )
    _HTTP3_PROBE_CACHE[resolved] = plan
    return plan


def _match_host_suffix(host: str, suffixes: tuple[str, ...]) -> bool:
    """Return True if lowercase host equals or ends with any suffix."""
    lowered: str = host.strip().lower().split(":", 1)[0]
    for suffix in suffixes:
        if suffix.startswith("."):
            if lowered.endswith(suffix):
                return True
        elif lowered == suffix:
            return True
    return False


class _AboutWebrtcTableParser(HTMLParser):
    """Locale-safe Firefox about:webrtc HTML parser keyed by data-l10n-id."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[tuple[list[str], list[list[tuple[str, str]]]]] = []
        self._in_table: bool = False
        self._cur_headers: list[str] = []
        self._cur_rows: list[list[tuple[str, str]]] = []
        self._in_row: bool = False
        self._is_header_row: bool = False
        self._cur_cells: list[tuple[str, str]] = []
        self._in_cell: bool = False
        self._cell_l10n: str = ""
        self._cell_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map: dict[str, str] = {k.lower(): (v or "") for k, v in attrs}
        tag_lower: str = tag.lower()
        if tag_lower == "table":
            self._in_table = True
            self._cur_headers = []
            self._cur_rows = []
        elif self._in_table and tag_lower == "tr":
            self._in_row = True
            self._is_header_row = False
            self._cur_cells = []
        elif self._in_row and tag_lower in {"th", "td"}:
            self._in_cell = True
            if tag_lower == "th":
                self._is_header_row = True
            self._cell_l10n = attr_map.get("data-l10n-id", "").strip()
            self._cell_text = []
        elif self._in_cell and not self._cell_l10n and "data-l10n-id" in attr_map:
            self._cell_l10n = attr_map["data-l10n-id"].strip()

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._cell_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower: str = tag.lower()
        if self._in_cell and tag_lower in {"th", "td"}:
            text: str = " ".join("".join(self._cell_text).split())
            self._cur_cells.append((self._cell_l10n, text))
            self._in_cell = False
        elif self._in_row and tag_lower == "tr":
            if self._is_header_row and not self._cur_headers:
                self._cur_headers = [l10n or txt.lower() for l10n, txt in self._cur_cells]
            elif self._cur_cells:
                self._cur_rows.append(self._cur_cells)
            self._in_row = False
        elif self._in_table and tag_lower == "table":
            if self._cur_rows:
                self.tables.append((self._cur_headers, self._cur_rows))
            self._in_table = False


def _parse_int_from_text(text: str) -> int:
    """Extract first integer from a table cell like '123,456' or '51200'."""
    cleaned: str = text.replace(",", "").strip()
    match = re.search(r"\d+", cleaned)
    return int(match.group(0)) if match else 0


def _extract_ip_and_port(candidate_text: str) -> tuple[str | None, int | None]:
    """Extract (normalized_ip, port) from an ICE candidate cell (IPv4, bracketed & unbracketed IPv6)."""
    v6_match = IPV6_PORT_RE.search(candidate_text)
    if v6_match:
        try:
            return normalize_ip(v6_match.group("ip")), int(v6_match.group("port"))
        except ValueError:
            pass

    # Real Firefox candidateToString() emits unbracketed `${ipv6}:${port}/${proto}(...)`
    first_token: str = candidate_text.strip().split()[0] if candidate_text.strip() else ""
    host_port_part: str = first_token.split("/", 1)[0]
    if host_port_part.count(":") >= 2:
        ip_part, port_part = host_port_part.rsplit(":", 1)
        if port_part.isdigit():
            try:
                return normalize_ip(ip_part), int(port_part)
            except ValueError:
                pass

    v4_match = IPV4_PORT_RE.search(candidate_text)
    if v4_match:
        try:
            return normalize_ip(v4_match.group("ip")), int(v4_match.group("port"))
        except ValueError:
            pass
    return None, None


def _is_nominated_ice_row(
    by_key: dict[str, tuple[str, str]],
    cells: list[tuple[str, str]],
) -> bool:
    """Return True if an about:webrtc ICE table row is nominated or succeeded."""
    state_entry = by_key.get("about-webrtc-ice-state") or by_key.get("ice state")
    nom_entry = (
        by_key.get("about-webrtc-nominated")
        or by_key.get("about-webrtc-ice-pair-nominated")
        or by_key.get("nominated")
    )
    sel_entry = by_key.get("about-webrtc-selected") or by_key.get("selected")
    state_text: str = f"{state_entry[0]} {state_entry[1]}".lower() if state_entry else ""
    nom_text: str = f"{nom_entry[0]} {nom_entry[1]}".lower() if nom_entry else ""
    sel_text: str = f"{sel_entry[0]} {sel_entry[1]}".lower() if sel_entry else ""
    row_all_text: str = " ".join(f"{l10n} {txt}" for l10n, txt in cells).lower()
    return (
        "nominated" in nom_text
        or "true" in nom_text
        or "true" in sel_text
        or "✓" in nom_text
        or "yes" in nom_text
        or "succeeded" in state_text
        or "about-webrtc-ice-pair-nominated" in row_all_text
    )


def _resolve_ice_candidate_transport(
    local_text: str,
    remote_text: str,
) -> tuple[bool, str | None, int | None, ProtocolName]:
    """Extract (is_relay, turn_url, local_port, transport_proto) from candidate strings."""
    local_lower: str = local_text.lower()
    turn_match = TURN_URL_RE.search(local_text)
    is_relay: bool = ("relay" in local_lower) or (turn_match is not None)
    turn_url: str | None = turn_match.group(1) if turn_match else None

    rel_port_match = REL_PORT_RE.search(local_text)
    _, local_cand_port = _extract_ip_and_port(local_text)
    # For relay candidates, local_cand_port is the TURN server's allocated peer-facing port,
    # NOT the client's local ephemeral socket port — only trust explicit rel-port > 0.
    if rel_port_match:
        parsed_rel: int = int(rel_port_match.group(1))
        local_port: int | None = parsed_rel if parsed_rel > 0 else None
    elif is_relay:
        local_port = None
    else:
        local_port = local_cand_port

    transport_proto: ProtocolName = "UDP"
    if turn_url is not None:
        if "transport=tcp" in turn_url.lower() or turn_url.lower().startswith("turns:"):
            transport_proto = "TCP"
    elif (
        "relay-tcp" in local_lower
        or "relay-tls" in local_lower
        or "/tcp" in local_lower
        or "/tcp" in remote_text.lower()
    ):
        transport_proto = "TCP"
    return is_relay, turn_url, local_port, transport_proto


def _parse_ice_row(
    headers: list[str],
    cells: list[tuple[str, str]],
    doc_turn_urls: tuple[str, ...] = (),
) -> WebrtcIceMatch | None:
    """Convert one parsed about:webrtc ICE table row into WebrtcIceMatch if nominated/active."""
    by_key: dict[str, tuple[str, str]] = {}
    for idx, (cell_l10n, cell_text) in enumerate(cells):
        header_key: str = headers[idx] if idx < len(headers) else ""
        if header_key:
            by_key[header_key] = (cell_l10n, cell_text)
        if cell_l10n:
            by_key[cell_l10n] = (cell_l10n, cell_text)

    local_entry = by_key.get("about-webrtc-local-candidate") or by_key.get("local candidate")
    remote_entry = by_key.get("about-webrtc-remote-candidate") or by_key.get("remote candidate")
    if local_entry is None or remote_entry is None or not _is_nominated_ice_row(by_key, cells):
        return None

    sent_entry = by_key.get("about-webrtc-ice-pair-bytes-sent") or by_key.get("bytes sent")
    recv_entry = by_key.get("about-webrtc-ice-pair-bytes-received") or by_key.get("bytes received")
    is_relay, turn_url, local_port, transport_proto = _resolve_ice_candidate_transport(
        local_entry[1], remote_entry[1]
    )
    remote_ip, remote_port = _extract_ip_and_port(remote_entry[1])
    fallback_urls: tuple[str, ...] = (
        tuple(url for url in doc_turn_urls if _parse_turn_url(url)[2] == transport_proto)
        if (is_relay and turn_url is None and doc_turn_urls)
        else ()
    )
    return WebrtcIceMatch(
        is_relay=is_relay,
        remote_ip=remote_ip,
        remote_port=remote_port,
        turn_url=turn_url,
        local_port=local_port,
        transport_proto=transport_proto,
        bytes_sent=_parse_int_from_text(sent_entry[1]) if sent_entry else 0,
        bytes_received=_parse_int_from_text(recv_entry[1]) if recv_entry else 0,
        turn_urls=fallback_urls,
    )


def parse_firefox_about_webrtc(html_path: Path) -> list[WebrtcIceMatch]:
    """Parse Firefox about:webrtc HTML dump using locale-safe data-l10n-id selectors."""
    if not html_path.is_file() or html_path.stat().st_size == 0:
        return []
    raw_html: str = html_path.read_text(encoding="utf-8", errors="replace")
    doc_turn_urls: tuple[str, ...] = tuple(dict.fromkeys(TURN_URL_RE.findall(raw_html)))
    parser = _AboutWebrtcTableParser()
    parser.feed(raw_html)

    matches: list[WebrtcIceMatch] = []
    for headers, rows in parser.tables:
        for row_cells in rows:
            ice_match: WebrtcIceMatch | None = _parse_ice_row(
                headers, row_cells, doc_turn_urls=doc_turn_urls
            )
            if ice_match is not None:
                matches.append(ice_match)
    return matches


def _chrome_last_stat_value(raw_values: Any) -> Any:
    """Return the latest sample from a Chrome webrtc-internals stat 'values' field."""
    if isinstance(raw_values, str):
        try:
            parsed: Any = json.loads(raw_values)
        except json.JSONDecodeError:
            return raw_values
        if isinstance(parsed, list):
            return parsed[-1] if parsed else None
        return parsed
    if isinstance(raw_values, list):
        return raw_values[-1] if raw_values else None
    return raw_values


def _to_int_or_none(val: Any) -> int | None:
    """Safely coerce a JSON scalar into int."""
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return int(val)
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def _read_chrome_dump_text(dump_path: Path) -> str | None:
    """Read a Chrome webrtc-internals dump (plain JSON/text or gzip-compressed .gz)."""
    try:
        raw_head: bytes = dump_path.read_bytes()[:2]
        if dump_path.suffix.lower() == ".gz" or raw_head == b"\x1f\x8b":
            with gzip.open(dump_path, "rt", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        return dump_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, EOFError, gzip.BadGzipFile):
        return None


def _build_chrome_ice_match(
    pair_obj: dict[str, Any],
    grouped: dict[str, dict[str, Any]],
    pc_turn_urls: tuple[str, ...],
) -> WebrtcIceMatch:
    """Convert one nominated Chrome candidate-pair stat object into a WebrtcIceMatch."""
    local_cand: dict[str, Any] = grouped.get(str(pair_obj.get("localCandidateId", "")), {})
    remote_cand: dict[str, Any] = grouped.get(str(pair_obj.get("remoteCandidateId", "")), {})
    raw_url: str = str(local_cand.get("url") or "").strip()
    turn_url: str | None = raw_url if raw_url.lower().startswith(("turn:", "turns:")) else None
    is_relay: bool = (str(local_cand.get("candidateType") or "").lower() == "relay") or (turn_url is not None)

    remote_ip_raw: Any = remote_cand.get("ip") or remote_cand.get("address")
    try:
        remote_ip: str | None = normalize_ip(str(remote_ip_raw)) if remote_ip_raw else None
    except ValueError:
        remote_ip = None

    # For relay candidates, relatedPort is the NAT external port (unreliable behind CGNAT/PAT).
    local_port: int | None = (
        None if is_relay else _to_int_or_none(local_cand.get("relatedPort") or local_cand.get("port"))
    )
    relay_proto: str = str(local_cand.get("relayProtocol") or "").lower()
    is_tcp_turn: bool = turn_url is not None and (
        "transport=tcp" in turn_url.lower() or turn_url.lower().startswith("turns:")
    )
    is_tcp_local: bool = relay_proto in {"tcp", "tls"} or str(local_cand.get("protocol") or "").lower() == "tcp"
    transport_proto: ProtocolName = "TCP" if (is_tcp_turn or is_tcp_local) else "UDP"
    fallback_urls: tuple[str, ...] = (
        tuple(u for u in pc_turn_urls if _parse_turn_url(u)[2] == transport_proto)
        if (is_relay and turn_url is None and pc_turn_urls)
        else ()
    )
    return WebrtcIceMatch(
        is_relay=is_relay,
        remote_ip=remote_ip,
        remote_port=_to_int_or_none(remote_cand.get("port")),
        turn_url=turn_url,
        local_port=local_port,
        transport_proto=transport_proto,
        bytes_sent=_to_int_or_none(pair_obj.get("bytesSent")) or 0,
        bytes_received=_to_int_or_none(pair_obj.get("bytesReceived")) or 0,
        turn_urls=fallback_urls,
    )


def parse_chrome_webrtc_internals(dump_path: Path) -> list[WebrtcIceMatch]:
    """Parse Chrome/Chromium chrome://webrtc-internals JSON/gzip dump into WebrtcIceMatch list."""
    if not dump_path.is_file() or dump_path.stat().st_size == 0:
        return []
    raw_text: str | None = _read_chrome_dump_text(dump_path)
    if not raw_text:
        return []
    try:
        root: Any = json.loads(raw_text)
    except json.JSONDecodeError:
        return []
    if not isinstance(root, dict):
        return []

    peer_conns: Any = root.get("PeerConnections")
    if not isinstance(peer_conns, dict):
        return []

    matches: list[WebrtcIceMatch] = []
    for pc_obj in peer_conns.values():
        if not isinstance(pc_obj, dict):
            continue
        stats_raw: Any = pc_obj.get("stats")
        if not isinstance(stats_raw, dict):
            continue

        pc_cfg_raw: str = str(pc_obj.get("rtcConfiguration") or "")
        pc_turn_urls: tuple[str, ...] = tuple(dict.fromkeys(TURN_URL_RE.findall(pc_cfg_raw)))

        grouped: dict[str, dict[str, Any]] = defaultdict(dict)
        for full_key, entry in stats_raw.items():
            if not isinstance(full_key, str) or "-" not in full_key or not isinstance(entry, dict):
                continue
            stat_id, metric = full_key.rsplit("-", 1)
            grouped[stat_id][metric] = _chrome_last_stat_value(entry.get("values"))
            if "statsType" in entry and "_type" not in grouped[stat_id]:
                grouped[stat_id]["_type"] = str(entry["statsType"])

        for obj in grouped.values():
            is_pair: bool = obj.get("_type") == "candidate-pair" or (
                "localCandidateId" in obj and "remoteCandidateId" in obj
            )
            if not is_pair:
                continue
            nominated: bool = bool(obj.get("nominated")) or str(obj.get("state", "")).lower() == "succeeded"
            if not nominated:
                continue
            matches.append(_build_chrome_ice_match(obj, grouped, pc_turn_urls))
    return matches


def parse_webrtc_dump(dump_path: Path) -> list[WebrtcIceMatch]:
    """Dispatch WebRTC dump parsing between Firefox about:webrtc HTML and Chrome JSON."""
    if dump_path.suffix.lower() in {".html", ".htm"}:
        return parse_firefox_about_webrtc(dump_path)
    return parse_chrome_webrtc_internals(dump_path)


def build_oracle_tshark_cmd(
    tshark_bin: Path,
    pcap_path: Path,
    sslkeylog_path: Path | None,
    field_plan: Http3FieldPlan,
) -> list[str]:
    """Build Offline Oracle v2 tshark command (never emits global -e udp.payload)."""
    cmd: list[str] = [str(tshark_bin), "-n", "-r", str(pcap_path)]
    if sslkeylog_path is not None and sslkeylog_path.is_file() and sslkeylog_path.stat().st_size > 0:
        cmd.extend(["-o", f"tls.keylog_file:{sslkeylog_path}"])
    cmd.extend(
        [
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=a",
            "-E",
            f"aggregator={TSHARK_AGGREGATOR}",
        ]
    )
    requested_fields: tuple[str, ...] = ORACLE_BASE_FIELDS + field_plan.fields
    for field_name in requested_fields:
        if field_plan.available_fields and field_name not in field_plan.available_fields:
            logger.warning("Skipping unsupported tshark field on this build: %s", field_name)
            continue
        cmd.extend(["-e", field_name])
    return cmd


def _split_agg(raw: str) -> list[str]:
    """Split a tshark unit-separator aggregated field cleanly."""
    if not raw:
        return []
    return [tok.strip() for tok in raw.split(TSHARK_AGGREGATOR) if tok.strip()]


def _ingest_generic_http3_headers(sig: FlowOracleSignals, row: dict[str, str]) -> None:
    """Pair generic http3.header.header.name + http3.headers.header.value via \\x1f."""
    names: list[str] = _split_agg(row.get("http3.header.header.name", ""))
    values: list[str] = _split_agg(row.get("http3.headers.header.value", ""))
    if not names:
        return
    sig.has_decrypted_proof = True
    for name, val in zip(names, values, strict=False):
        lowered: str = name.lower()
        if lowered in {":authority", "host"}:
            sig.hosts.add(val.lower())
        elif lowered == ":path":
            sig.paths.add(val)
        elif lowered == ":method":
            sig.methods.add(val.upper())
        elif lowered == "content-type":
            sig.content_types.add(val.lower())
        elif lowered == "content-disposition":
            sig.content_dispositions.add(val.lower())


def _harvest_dns_row(signals: OraclePcapSignals, row: dict[str, str]) -> None:
    """Record passive DNS A/AAAA mappings (including LAN router DNS)."""
    qry_names: list[str] = [q.lower().rstrip(".") for q in _split_agg(row.get("dns.qry.name", ""))]
    dns_ips: list[str] = _split_agg(row.get("dns.a", "")) + _split_agg(row.get("dns.aaaa", ""))
    for qname in qry_names:
        for ip_tok in dns_ips:
            try:
                norm_ip: str = normalize_ip(ip_tok)
            except ValueError:
                continue
            signals.ip_to_hostnames[norm_ip].add(qname)
            signals.hostname_to_ips[qname].add(norm_ip)


def _ingest_flow_signals(
    sig: FlowOracleSignals,
    row: dict[str, str],
    field_plan: Http3FieldPlan,
) -> None:
    """Ingest SNI, WebSocket, and decrypted HTTP/1.1, HTTP/2, HTTP/3 headers for one packet."""
    for sni in _split_agg(row.get("tls.handshake.extensions_server_name", "")):
        lowered_sni: str = sni.lower()
        sig.sni_hosts.add(lowered_sni)
        sig.hosts.add(lowered_sni)

    protocols_set: set[str] = set(row.get("frame.protocols", "").lower().split(":"))
    if "websocket" in protocols_set or bool(row.get("websocket.opcode", "").strip()):
        sig.has_websocket = True
        sig.has_decrypted_proof = True
    if "websocket" in row.get("http.upgrade", "").lower() and "101" in row.get("http.response.code", ""):
        sig.has_websocket = True
        sig.has_decrypted_proof = True

    col_targets: tuple[tuple[tuple[str, ...], set[str], str], ...] = (
        (("http.host", "http2.headers.authority", "http3.headers.authority"), sig.hosts, "lower"),
        (("http.request.uri", "http2.headers.path", "http3.headers.path"), sig.paths, "raw"),
        (("http.request.method", "http2.headers.method", "http3.headers.method"), sig.methods, "upper"),
        (("http.content_type", "http2.headers.content_type", "http3.headers.content_type"), sig.content_types, "lower"),
        (("http2.headers.content_disposition", "http3.headers.content_disposition"), sig.content_dispositions, "lower"),
    )
    for cols, dest, mode in col_targets:
        for col in cols:
            vals: list[str] = _split_agg(row.get(col, ""))
            if not vals:
                continue
            sig.has_decrypted_proof = True
            if mode == "lower":
                dest.update(v.lower() for v in vals)
            elif mode == "upper":
                dest.update(v.upper() for v in vals)
            else:
                dest.update(vals)

    for resp_line in _split_agg(row.get("http.response.line", "")):
        lower_line: str = resp_line.lower()
        if lower_line.startswith("content-disposition:"):
            disp_val: str = lower_line.split(":", 1)[1].strip()
            if disp_val:
                sig.has_decrypted_proof = True
                sig.content_dispositions.add(disp_val)

    if not field_plan.use_direct_fields:
        _ingest_generic_http3_headers(sig, row)


def parse_oracle_tsv_lines(
    lines: list[str],
    local_ips: frozenset[str],
    field_plan: Http3FieldPlan,
) -> OraclePcapSignals:
    """Parse Oracle TSV lines strictly with split('\\t') and QUOTE_NONE semantics."""
    signals = OraclePcapSignals()
    if not lines:
        return signals
    norm_local: frozenset[str] = frozenset(normalize_ip(ip) for ip in local_ips)
    headers: list[str] = lines[0].rstrip("\r\n").split("\t")

    for raw_line in lines[1:]:
        parts: list[str] = raw_line.rstrip("\r\n").split("\t")
        if len(parts) < len(headers):
            parts.extend([""] * (len(headers) - len(parts)))
        row: dict[str, str] = dict(zip(headers, parts, strict=False))

        _harvest_dns_row(signals, row)

        parsed = extract_l3_l4_tuple(row)
        if parsed is None:
            continue
        _, src_ip, dst_ip, _, _, proto, sp, dp, _, _ = parsed
        if src_ip in norm_local:
            key = FlowKey(proto, src_ip, sp, dst_ip, dp)
        elif dst_ip in norm_local:
            key = FlowKey(proto, dst_ip, dp, src_ip, sp)
        else:
            continue

        sig: FlowOracleSignals = signals.flows.setdefault(key, FlowOracleSignals())
        _ingest_flow_signals(sig, row, field_plan)

    return signals


def extract_oracle_signals(
    pcap_path: Path,
    sslkeylog_path: Path | None,
    tshark_bin: Path,
    field_plan: Http3FieldPlan,
    local_ips: frozenset[str],
) -> OraclePcapSignals:
    """Run tshark to gather decrypted HTTP2/3/WSS + passive DNS/SNI oracle signals."""
    cmd: list[str] = build_oracle_tshark_cmd(tshark_bin, pcap_path, sslkeylog_path, field_plan)
    lines, _ = run_tshark_fields(cmd)
    return parse_oracle_tsv_lines(lines, local_ips=local_ips, field_plan=field_plan)


def _parse_turn_url(turn_url: str) -> tuple[str | None, int | None, ProtocolName]:
    """Parse turn:/turns:host:port?transport=tcp|udp into (host, port, protocol)."""
    normalized_url: str = re.sub(r"^(turns?):", r"\1://", turn_url, count=1, flags=re.IGNORECASE)
    parsed = urlparse(normalized_url)
    host: str | None = parsed.hostname.lower() if parsed.hostname else None
    scheme: str = parsed.scheme.lower()
    qs = parse_qs(parsed.query)
    transport_vals: list[str] = [v.lower() for v in qs.get("transport", [])]
    proto: ProtocolName = "TCP" if ("tcp" in transport_vals or scheme == "turns") else "UDP"
    default_port: int = 5349 if scheme == "turns" else 3478
    port: int | None = parsed.port or default_port
    return host, port, proto


def _check_single_udp_flow_rfc7983(pcap_path: Path, key: FlowKey, tshark_bin: Path) -> bool:
    """Run RFC 7983 first-byte STUN/DTLS/SRTP check on one proven UDP WebRTC flow."""
    ip_field: str = "ipv6.addr" if ":" in key.remote_ip else "ip.addr"
    display_filter: str = (
        f"udp and {ip_field}=={key.remote_ip} and udp.port=={key.remote_port} "
        f"and udp.port=={key.client_port}"
    )
    cmd: list[str] = [
        str(tshark_bin),
        "-n",
        "-r",
        str(pcap_path),
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "stun.type",
        "-e",
        "dtls.record.content_type",
        "-e",
        "data.data",
    ]
    try:
        lines, _ = run_tshark_fields(cmd)
    except Exception as exc:
        logger.warning("RFC 7983 cross-check skipped for %s: %s", key, exc)
        return False

    for line in lines[:50]:
        cols: list[str] = line.rstrip("\r\n").split("\t")
        if (len(cols) > 0 and cols[0].strip()) or (len(cols) > 1 and cols[1].strip()):
            return True
        data_hex: str = cols[2].strip().replace(":", "") if len(cols) > 2 else ""
        if len(data_hex) >= 2:
            try:
                b0: int = int(data_hex[:2], 16)
            except ValueError:
                continue
            if 0x00 <= b0 <= 0x03 or 0x14 <= b0 <= 0x3F or 0x80 <= b0 <= 0xBF:
                return True
    return False


def run_rfc7983_crosscheck(
    pcap_path: Path,
    udp_candidates: list[FlowKey],
    tshark_bin: Path,
) -> dict[FlowKey, bool]:
    """Targeted secondary RFC 7983 STUN/DTLS/SRTP first-byte check on proven UDP WebRTC flows."""
    if not udp_candidates or not pcap_path.is_file():
        return {key: False for key in udp_candidates}
    return {key: _check_single_udp_flow_rfc7983(pcap_path, key, tshark_bin) for key in udp_candidates}


def _match_turn_relay_webrtc(
    flow: BlindFlow,
    sig: FlowOracleSignals,
    ice: WebrtcIceMatch,
    remote_norm: str,
    hostname_to_ips: dict[str, set[str]],
) -> tuple[WebrtcTransport, OracleEvidenceCode] | None:
    """Match a BlindFlow against a nominated TURN-UDP or TURN-TCP/TLS relay candidate."""
    candidate_urls: list[str] = ([ice.turn_url] if ice.turn_url is not None else []) + list(ice.turn_urls)
    if not candidate_urls:
        return None
    if (
        flow.fwd_l4_payload_bytes < MIN_CALL_DIRECTION_BYTES
        or flow.rev_l4_payload_bytes < MIN_CALL_DIRECTION_BYTES
    ):
        return None
    if ice.local_port is not None and flow.key.client_port != ice.local_port:
        return None
    for cand_url in candidate_urls:
        turn_host, turn_port, turn_proto = _parse_turn_url(cand_url)
        if flow.key.protocol != turn_proto:
            continue
        if turn_port is not None and flow.key.remote_port != turn_port:
            continue
        resolved_ips: set[str] = set()
        if turn_host is not None:
            resolved_ips.update(hostname_to_ips.get(turn_host, set()))
            try:
                resolved_ips.add(normalize_ip(turn_host))
            except ValueError:
                pass
        if (remote_norm in resolved_ips) or (turn_host is not None and turn_host in sig.hosts):
            if turn_proto == "TCP":
                return (WebrtcTransport.TURN_TCP_TLS, OracleEvidenceCode.RT_WEBRTC_DUMP_TURN_TCP_TLS)
            return (WebrtcTransport.TURN_UDP, OracleEvidenceCode.RT_WEBRTC_DUMP_TURN_UDP)
    return None


def _match_webrtc_flow(
    flow: BlindFlow,
    sig: FlowOracleSignals,
    ice_matches: list[WebrtcIceMatch],
    hostname_to_ips: dict[str, set[str]],
) -> tuple[WebrtcTransport, OracleEvidenceCode] | None:
    """Match a BlindFlow against nominated about:webrtc direct UDP or TURN relay pairs."""
    if is_excluded_ip(flow.key.remote_ip, exclude_private=True):
        return None
    if (
        flow.fwd_packets < MIN_CALL_DIRECTION_PACKETS
        or flow.rev_packets < MIN_CALL_DIRECTION_PACKETS
        or flow.total_packets < MIN_CALL_TOTAL_PACKETS
        or flow.duration_s < MIN_CALL_DURATION_S
    ):
        return None

    remote_norm: str = normalize_ip(flow.key.remote_ip)
    for ice in ice_matches:
        if ice.bytes_sent < MIN_CALL_DIRECTION_BYTES or ice.bytes_received < MIN_CALL_DIRECTION_BYTES:
            continue
        if not ice.is_relay:
            if (
                flow.key.protocol == "UDP"
                and ice.remote_ip is not None
                and ice.remote_port is not None
                and normalize_ip(ice.remote_ip) == remote_norm
                and ice.remote_port == flow.key.remote_port
            ):
                return (WebrtcTransport.UDP, OracleEvidenceCode.RT_WEBRTC_DUMP_UDP_ACTIVE_RTP)
        else:
            relay_hit = _match_turn_relay_webrtc(flow, sig, ice, remote_norm, hostname_to_ips)
            if relay_hit is not None:
                return relay_hit
    return None


def _match_zoom_wss_flow(
    flow: BlindFlow,
    sig: FlowOracleSignals,
    all_hosts: set[str],
) -> tuple[WebrtcTransport, OracleEvidenceCode] | None:
    """Match Zoom Web decrypted wss:// TCP/TLS bidirectional media flow."""
    if flow.key.protocol != "TCP" or is_excluded_ip(flow.key.remote_ip, exclude_private=True):
        return None
    if not sig.has_websocket:
        return None
    if not any(_match_host_suffix(h, (".zoom.us", "zoom.us", ".zoomgov.com", "zoomgov.com")) for h in all_hosts):
        return None
    if (
        flow.fwd_packets < MIN_CALL_DIRECTION_PACKETS
        or flow.rev_packets < MIN_CALL_DIRECTION_PACKETS
        or flow.fwd_l4_payload_bytes < MIN_CALL_DIRECTION_BYTES
        or flow.rev_l4_payload_bytes < MIN_CALL_DIRECTION_BYTES
        or flow.total_packets < MIN_CALL_TOTAL_PACKETS
        or flow.duration_s < MIN_CALL_DURATION_S
    ):
        return None
    return (WebrtcTransport.ZOOM_WSS_TCP, OracleEvidenceCode.RT_ZOOM_DECRYPTED_WSS_BIDIR)


def _has_non_media_mime_or_attachment(sig: FlowOracleSignals) -> bool:
    """Return True if Multimedia non-media MIME denylist triggers (applied FIRST!)."""
    for disp in sig.content_dispositions:
        if "attachment" in disp:
            return True
    for ctype in sig.content_types:
        base_ct: str = ctype.split(";", 1)[0].strip().lower()
        if any(base_ct.startswith(prefix) for prefix in NON_MEDIA_MIME_PREFIXES):
            return True
    return False


def _match_multimedia_flow(
    app_preset: AppPreset,
    flow: BlindFlow,
    sig: FlowOracleSignals,
    all_hosts: set[str],
) -> OracleEvidenceCode | None:
    """Apply Spec 03 §4.2 Multimedia-Streaming multi-proof rules."""
    if is_excluded_ip(flow.key.remote_ip, exclude_private=True):
        return None
    if _has_non_media_mime_or_attachment(sig):
        return None
    if flow.total_l4_payload_bytes < MIN_MULTIMEDIA_BYTES:
        return None

    if app_preset == AppPreset.YOUTUBE:
        has_videoplayback: bool = any("/videoplayback" in p for p in sig.paths)
        has_googlevideo: bool = any(_match_host_suffix(h, (".googlevideo.com",)) for h in all_hosts)
        if (has_videoplayback or has_googlevideo) and flow.duration_s >= MIN_YOUTUBE_DURATION_S:
            return OracleEvidenceCode.MM_YT_DECRYPTED_VIDEOPLAYBACK
        return None

    if app_preset == AppPreset.NETFLIX:
        has_nflx_cdn: bool = any(_match_host_suffix(h, (".nflxvideo.net",)) for h in all_hosts)
        has_range: bool = any("/range/" in p for p in sig.paths)
        if has_nflx_cdn or has_range:
            return OracleEvidenceCode.MM_NETFLIX_CDN_MEDIA
        return None

    if app_preset == AppPreset.SPOTIFY:
        has_audio_ct: bool = any(ct.split(";", 1)[0].strip().startswith("audio/") for ct in sig.content_types)
        has_audio_path: bool = any("/audio/" in p.lower() for p in sig.paths)
        has_spotify_cdn: bool = any(SPOTIFY_AUDIO_HOST_RE.match(h) is not None for h in all_hosts)
        if has_audio_ct or has_audio_path or has_spotify_cdn:
            return OracleEvidenceCode.MM_SPOTIFY_AUDIO_CDN
        return None

    return None


def _match_google_drive_bulk(
    flow: BlindFlow,
    all_hosts: set[str],
    lower_paths: set[str],
    has_attachment: bool,
) -> OracleEvidenceCode | None:
    """Match Google Drive upload and download Bulk-Transfer flows."""
    is_google_host: bool = any(
        _match_host_suffix(h, (".google.com", ".googleapis.com")) for h in all_hosts
    )
    has_upload_path: bool = any(
        p.startswith("/upload/")
        or "/upload/drive" in p
        or "/upload/resumableupload" in p
        or "/upload/v1/items:upload" in p
        for p in lower_paths
    )
    if is_google_host and has_upload_path and flow.fwd_l4_payload_bytes > flow.rev_l4_payload_bytes:
        return OracleEvidenceCode.BULK_GDRIVE_UPLOAD_API
    is_drive_dl_host: bool = any(
        _match_host_suffix(
            h,
            (
                "drive.usercontent.google.com",
                ".usercontent.google.com",
                "docs.googleusercontent.com",
                ".googleusercontent.com",
            ),
        )
        for h in all_hosts
    )
    if (
        is_drive_dl_host
        and flow.rev_l4_payload_bytes > flow.fwd_l4_payload_bytes
        and (has_attachment or any("/download" in p for p in lower_paths))
    ):
        return OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT
    return None


def _match_onedrive_bulk(
    flow: BlindFlow,
    sig: FlowOracleSignals,
    all_hosts: set[str],
    lower_paths: set[str],
    has_attachment: bool,
) -> OracleEvidenceCode | None:
    """Match MS Teams / OneDrive / SharePoint upload and download Bulk-Transfer flows."""
    if not any(_match_host_suffix(h, ONEDRIVE_TEAMS_SUFFIXES) for h in all_hosts):
        return None
    is_octet: bool = any("application/octet-stream" in ct for ct in sig.content_types)
    has_item_or_upload: bool = any("/uploadsession" in p or "/items/" in p for p in lower_paths)
    if flow.fwd_l4_payload_bytes > flow.rev_l4_payload_bytes:
        if "PUT" in sig.methods or has_item_or_upload or is_octet:
            return OracleEvidenceCode.BULK_ONEDRIVE_UPLOAD_SESSION
        return None
    if has_attachment or is_octet or any("/download" in p or "/items/" in p for p in lower_paths):
        return OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT
    return None


def _match_public_download_bulk(
    lower_paths: set[str],
    has_attachment: bool,
) -> OracleEvidenceCode | None:
    """Match Public Browser Downloads by Content-Disposition or archive extension."""
    if has_attachment:
        return OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT
    for path in lower_paths:
        path_no_qs: str = path.split("?", 1)[0]
        if "/__down?bytes=" in path or any(path_no_qs.endswith(ext) for ext in PUBLIC_BULK_EXTENSIONS):
            return OracleEvidenceCode.BULK_PUBLIC_MIRROR_DOWNLOAD
    return None


def _match_bulk_flow(
    app_preset: AppPreset,
    flow: BlindFlow,
    sig: FlowOracleSignals,
    all_hosts: set[str],
) -> OracleEvidenceCode | None:
    """Apply Spec 03 §4.3 Bulk-Transfer multi-proof rules (denylist FIRST, proof BEFORE ancillary)."""
    if is_excluded_ip(flow.key.remote_ip, exclude_private=True):
        return None
    if any(_match_host_suffix(h, BULK_ASSET_UPDATER_SUFFIXES) for h in all_hosts):
        return None
    if flow.total_l4_payload_bytes < MIN_BULK_BYTES:
        return None
    dominance: float = max(flow.fwd_l4_payload_bytes, flow.rev_l4_payload_bytes) / max(
        1, flow.total_l4_payload_bytes
    )
    if dominance < MIN_BULK_DOMINANCE:
        return None

    has_attachment: bool = any("attachment" in d for d in sig.content_dispositions)
    lower_paths: set[str] = {p.lower() for p in sig.paths}
    if app_preset == AppPreset.GOOGLE_DRIVE:
        return _match_google_drive_bulk(flow, all_hosts, lower_paths, has_attachment)
    if app_preset == AppPreset.MS_TEAMS_FILES:
        return _match_onedrive_bulk(flow, sig, all_hosts, lower_paths, has_attachment)
    if app_preset == AppPreset.PUBLIC_DOWNLOADS:
        return _match_public_download_bulk(lower_paths, has_attachment)
    return None


def _has_lan_shortcut_ice_pair(ice_matches: list[WebrtcIceMatch]) -> bool:
    """Return True if an active nominated WebRTC ICE pair ran directly over a private LAN IP."""
    for ice in ice_matches:
        if ice.is_relay or ice.remote_ip is None:
            continue
        if (
            ice.bytes_sent >= MIN_CALL_DIRECTION_BYTES
            and ice.bytes_received >= MIN_CALL_DIRECTION_BYTES
            and is_excluded_ip(ice.remote_ip, exclude_private=True)
        ):
            return True
    return False


def _grade_primary_flow(
    *,
    app_preset: AppPreset,
    expected_qos: QosClass | None,
    key: FlowKey,
    flow: BlindFlow,
    sig: FlowOracleSignals,
    all_hosts: set[str],
    ice_matches: list[WebrtcIceMatch],
    hostname_to_ips: dict[str, set[str]],
    crosscheck_map: dict[FlowKey, bool],
) -> OracleFlowGrade | None:
    """Return a PRIMARY_TARGET OracleFlowGrade if flow satisfies the preset's rules."""
    if app_preset in WEBRTC_PRESETS:
        rt_match = _match_webrtc_flow(flow, sig, ice_matches, hostname_to_ips)
        if rt_match is None:
            return None
        transport, evidence = rt_match
        return OracleFlowGrade(
            key=key,
            stratum=Stratum.PRIMARY_TARGET,
            qos_class=QosClass.REAL_TIME,
            webrtc_transport=transport,
            oracle_evidence_code=evidence,
            rfc7983_crosscheck_pass=crosscheck_map.get(key, False),
        )
    if app_preset == AppPreset.ZOOM_WEB:
        zoom_match = _match_zoom_wss_flow(flow, sig, all_hosts)
        if zoom_match is None:
            return None
        transport, evidence = zoom_match
        return OracleFlowGrade(
            key=key,
            stratum=Stratum.PRIMARY_TARGET,
            qos_class=QosClass.REAL_TIME,
            webrtc_transport=transport,
            oracle_evidence_code=evidence,
            rfc7983_crosscheck_pass=False,
        )
    if expected_qos == QosClass.MULTIMEDIA:
        mm_evidence = _match_multimedia_flow(app_preset, flow, sig, all_hosts)
        if mm_evidence is not None:
            return OracleFlowGrade(
                key=key,
                stratum=Stratum.PRIMARY_TARGET,
                qos_class=QosClass.MULTIMEDIA,
                webrtc_transport=WebrtcTransport.NONE,
                oracle_evidence_code=mm_evidence,
            )
    if expected_qos == QosClass.BULK:
        bulk_evidence = _match_bulk_flow(app_preset, flow, sig, all_hosts)
        if bulk_evidence is not None:
            return OracleFlowGrade(
                key=key,
                stratum=Stratum.PRIMARY_TARGET,
                qos_class=QosClass.BULK,
                webrtc_transport=WebrtcTransport.NONE,
                oracle_evidence_code=bulk_evidence,
            )
    return None


def _determine_void_reason(
    *,
    app_preset: AppPreset,
    expected_qos: QosClass | None,
    primary_count: int,
    ice_matches: list[WebrtcIceMatch],
    congestion: bool,
    max_unattributed_bytes: int,
) -> str | None:
    """Return session void reason for LAN P2P shortcuts or Real-Time background congestion."""
    if app_preset in WEBRTC_PRESETS and primary_count == 0 and _has_lan_shortcut_ice_pair(ice_matches):
        return (
            "Same-Wi-Fi / LAN P2P call detected (private local IP peer). "
            "Turn Wi-Fi OFF on the 2nd device and use 4G/5G mobile data (or call a remote groupmate)."
        )
    if congestion and expected_qos == QosClass.REAL_TIME:
        mb_val: float = max_unattributed_bytes / (1024 * 1024)
        return (
            f"Background congestion detected during Real-Time call "
            f"({mb_val:.1f} MB unattributed_other flow > 25 MB threshold)."
        )
    return None


def grade_flows_from_signals(
    *,
    app_preset: AppPreset,
    blind_result: BlindExtractionResult,
    signals: OraclePcapSignals,
    ice_matches: list[WebrtcIceMatch],
    idle_remote_ips: frozenset[str],
    rfc7983_results: dict[FlowKey, bool] | None = None,
) -> OracleGradingResult:
    """Pure grading engine mapping blind flows + oracle signals to OracleGradingResult."""
    expected_qos: QosClass | None = APP_PRESET_TO_QOS_CLASS.get(app_preset)
    norm_idle: frozenset[str] = frozenset(normalize_ip(ip) for ip in idle_remote_ips)
    grades: dict[FlowKey, OracleFlowGrade] = {}
    stratum_counts: dict[str, int] = {s.value: 0 for s in Stratum}
    max_unattributed_bytes: int = 0
    crosscheck_map: dict[FlowKey, bool] = rfc7983_results or {}

    for key, flow in blind_result.flows.items():
        sig: FlowOracleSignals = signals.flows.get(key, FlowOracleSignals())
        remote_norm: str = normalize_ip(key.remote_ip)
        all_hosts: set[str] = set(sig.hosts) | set(signals.ip_to_hostnames.get(remote_norm, set()))
        primary_grade = _grade_primary_flow(
            app_preset=app_preset,
            expected_qos=expected_qos,
            key=key,
            flow=flow,
            sig=sig,
            all_hosts=all_hosts,
            ice_matches=ice_matches,
            hostname_to_ips=signals.hostname_to_ips,
            crosscheck_map=crosscheck_map,
        )
        if primary_grade is not None:
            grades[key] = primary_grade
            stratum_counts[Stratum.PRIMARY_TARGET.value] += 1
            continue

        if sig.has_decrypted_proof:
            stratum = Stratum.ANCILLARY_APP
        elif remote_norm in norm_idle:
            stratum = Stratum.IDLE_BACKGROUND
        else:
            stratum = Stratum.UNATTRIBUTED_OTHER
            if flow.total_l4_payload_bytes > max_unattributed_bytes:
                max_unattributed_bytes = flow.total_l4_payload_bytes

        grades[key] = OracleFlowGrade(
            key=key,
            stratum=stratum,
            qos_class=None,
            webrtc_transport=WebrtcTransport.NONE,
            oracle_evidence_code=None,
        )
        stratum_counts[stratum.value] += 1

    congestion: bool = max_unattributed_bytes > BACKGROUND_CONGESTION_BYTES
    void_reason: str | None = _determine_void_reason(
        app_preset=app_preset,
        expected_qos=expected_qos,
        primary_count=stratum_counts[Stratum.PRIMARY_TARGET.value],
        ice_matches=ice_matches,
        congestion=congestion,
        max_unattributed_bytes=max_unattributed_bytes,
    )
    return OracleGradingResult(
        grades=grades,
        stratum_counts=stratum_counts,
        background_congestion_detected=congestion,
        max_unattributed_bytes=max_unattributed_bytes,
        void_reason=void_reason,
    )


def _validate_mandatory_oracle_inputs(
    app_preset: AppPreset,
    sslkeylog_path: Path | None,
    webrtc_html_path: Path | None,
) -> tuple[list[WebrtcIceMatch], str | None]:
    """Verify required WebRTC dump and sslkeys.log exist and are non-empty."""
    ice_matches: list[WebrtcIceMatch] = []
    if app_preset in WEBRTC_PRESETS:
        if webrtc_html_path is None or not webrtc_html_path.is_file():
            msg: str = (
                "Mandatory Chrome webrtc-internals dump not found in downloads_tmp or staging folder."
                if app_preset == AppPreset.MESSENGER_CALL
                else "Mandatory about:webrtc dump not found in staging folder."
            )
            return [], msg
        ice_matches = parse_webrtc_dump(webrtc_html_path)
        if not ice_matches:
            return [], "Mandatory WebRTC dump contained no nominated ICE pairs."

    if app_preset in SSLKEYLOG_REQUIRED_PRESETS:
        if sslkeylog_path is None or not sslkeylog_path.is_file() or sslkeylog_path.stat().st_size == 0:
            return [], "Mandatory sslkeys.log is missing or 0 bytes."
    return ice_matches, None


def run_oracle_grading(
    pcap_path: Path,
    sslkeylog_path: Path | None,
    webrtc_html_path: Path | None,
    app_preset: AppPreset,
    blind_result: BlindExtractionResult,
    idle_remote_ips: frozenset[str],
    tshark_bin: Path,
    local_ips: frozenset[str] | None = None,
) -> OracleGradingResult:
    """Execute full Offline Oracle v2 grading for a completed capture session."""
    ice_matches, missing_reason = _validate_mandatory_oracle_inputs(
        app_preset, sslkeylog_path, webrtc_html_path
    )
    if missing_reason is not None:
        return OracleGradingResult(
            grades={},
            stratum_counts={s.value: 0 for s in Stratum},
            background_congestion_detected=False,
            max_unattributed_bytes=0,
            void_reason=missing_reason,
        )

    inferred_local_ips: frozenset[str] = (
        local_ips
        if local_ips is not None
        else frozenset(flow.key.client_ip for flow in blind_result.flows.values())
    )
    field_plan: Http3FieldPlan = probe_tshark_http3_fields(tshark_bin)
    signals: OraclePcapSignals = extract_oracle_signals(
        pcap_path=pcap_path,
        sslkeylog_path=sslkeylog_path,
        tshark_bin=tshark_bin,
        field_plan=field_plan,
        local_ips=inferred_local_ips,
    )
    initial: OracleGradingResult = grade_flows_from_signals(
        app_preset=app_preset,
        blind_result=blind_result,
        signals=signals,
        ice_matches=ice_matches,
        idle_remote_ips=idle_remote_ips,
    )

    # Targeted secondary RFC 7983 cross-check ONLY on proven UDP WebRTC flows
    udp_webrtc_keys: list[FlowKey] = [
        key
        for key, grade in initial.grades.items()
        if grade.stratum == Stratum.PRIMARY_TARGET
        and grade.webrtc_transport in {WebrtcTransport.UDP, WebrtcTransport.TURN_UDP}
    ]
    if not udp_webrtc_keys:
        return initial

    rfc_results: dict[FlowKey, bool] = run_rfc7983_crosscheck(
        pcap_path=pcap_path,
        udp_candidates=udp_webrtc_keys,
        tshark_bin=tshark_bin,
    )
    updated_grades: dict[FlowKey, OracleFlowGrade] = {
        key: (
            replace(grade, rfc7983_crosscheck_pass=rfc_results[key])
            if key in rfc_results
            else grade
        )
        for key, grade in initial.grades.items()
    }
    return replace(initial, grades=updated_grades)
