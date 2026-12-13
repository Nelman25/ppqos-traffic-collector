"""Blind 100-packet wire extractor (zero Oracle inputs, tshark desegmentation OFF)."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from collector.schemas import (
    MAX_PACKETS_PER_FLOW,
    MIN_E2_QUIC_AWARE_PACKETS,
    TSHARK_AGGREGATOR,
    WIRE_MTU_BYTES,
    BlindExtractionResult,
    BlindFlow,
    FlowKey,
    PacketRecord,
    ProtocolName,
    QuicHeaderForm,
    is_excluded_ip,
    normalize_ip,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

TRUNCATED_PCAP_MARKER: Final[str] = "cut short in the middle of a packet"

EXTRACTOR_FIELDS: Final[tuple[str, ...]] = (
    "frame.time_epoch",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ip.len",
    "ip.flags.mf",
    "ip.frag_offset",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.plen",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.len",
    "tcp.flags",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "tls.record.content_type",
    "tls.handshake.type",
    "dtls.record.content_type",
    "dtls.handshake.type",
    "stun.type",
    "stun.channel",
    "quic.header_form",
)

TLS_CONTENT_TYPE_BITS: Final[dict[int, int]] = {
    20: 0x01,  # ChangeCipherSpec
    21: 0x02,  # Alert
    22: 0x04,  # Handshake
    23: 0x08,  # Application Data
}


class TsharkExtractionError(RuntimeError):
    """Raised when tshark fails during blind packet extraction."""


def build_extractor_tshark_cmd(tshark_bin: Path, pcap_path: Path) -> list[str]:
    """Build the exact blind-extractor tshark command with desegmentation OFF."""
    cmd: list[str] = [
        str(tshark_bin),
        "-n",
        "-r",
        str(pcap_path),
        "-o",
        "ip.defragment:FALSE",
        "-o",
        "ipv6.defragment:FALSE",
        "-o",
        "tcp.desegment_tcp_streams:FALSE",
        "-o",
        "tls.desegment_ssl_records:FALSE",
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
    for field_name in EXTRACTOR_FIELDS:
        cmd.extend(["-e", field_name])
    return cmd


def run_tshark_fields(cmd: list[str]) -> tuple[list[str], bool]:
    """Execute tshark and return output lines plus whether exit-code-2 salvage occurred."""
    proc: subprocess.CompletedProcess[str] = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    salvaged: bool = False
    if proc.returncode == 2:
        stderr_lower: str = proc.stderr.lower()
        if TRUNCATED_PCAP_MARKER in stderr_lower and proc.stdout.strip():
            logger.warning(
                "tshark returned exit code 2 (truncated trailing packet); salvaging complete packets."
            )
            salvaged = True
        else:
            raise TsharkExtractionError(
                f"tshark failed with exit code 2: {proc.stderr.strip()}"
            )
    elif proc.returncode != 0:
        raise TsharkExtractionError(
            f"tshark failed with exit code {proc.returncode}: {proc.stderr.strip()}"
        )

    lines: list[str] = [line for line in proc.stdout.splitlines() if line.strip()]
    return lines, salvaged


def _first_token(raw: str) -> str:
    """Return the first unit-separator-delimited scalar token."""
    if not raw:
        return ""
    return raw.split(TSHARK_AGGREGATOR, 1)[0].strip()


def _parse_int(raw: str, default: int = 0) -> int:
    """Parse decimal or 0x-hex integer safely from first tshark token."""
    token: str = _first_token(raw)
    if not token:
        return default
    try:
        return int(token, 0)
    except ValueError:
        return default


def _parse_bool_flag(raw: str) -> bool:
    """Parse tshark boolean/int flag ('1', 'True', 'true')."""
    token: str = _first_token(raw).lower()
    return token in {"1", "true", "yes"}


def compute_tls_record_info(
    raw_content_types: str,
    raw_handshake_types: str,
) -> tuple[int, int, bool]:
    """Compute (tls_record_mask, first_tls_record_type, has_tls_handshake_type)."""
    mask: int = 0
    first_type: int = 0
    if raw_content_types:
        for tok in raw_content_types.split(TSHARK_AGGREGATOR):
            stripped: str = tok.strip()
            if not stripped:
                continue
            try:
                val: int = int(stripped, 0)
            except ValueError:
                continue
            bit: int = TLS_CONTENT_TYPE_BITS.get(val, 0)
            if bit != 0:
                mask |= bit
                if first_type == 0:
                    first_type = val
    has_hs: bool = bool(raw_handshake_types.strip())
    return mask, first_type, has_hs


def compute_dtls_handshake(raw_content_types: str, raw_handshake_types: str) -> bool:
    """Return True iff DTLS handshake type or control record (20, 21, 22) is present."""
    if raw_handshake_types.strip():
        return True
    if not raw_content_types:
        return False
    for tok in raw_content_types.split(TSHARK_AGGREGATOR):
        stripped: str = tok.strip()
        if not stripped:
            continue
        try:
            if int(stripped, 0) in {20, 21, 22}:
                return True
        except ValueError:
            continue
    return False


def parse_quic_header_form(raw_quic_forms: str) -> QuicHeaderForm:
    """Derive QuicHeaderForm strictly from tshark's quic.header_form dissector."""
    if not raw_quic_forms.strip():
        return QuicHeaderForm.NONE
    forms: set[int] = set()
    for tok in raw_quic_forms.split(TSHARK_AGGREGATOR):
        stripped: str = tok.strip()
        if not stripped:
            continue
        try:
            forms.add(int(stripped, 0))
        except ValueError:
            continue
    if 1 in forms and 0 in forms:
        return QuicHeaderForm.COALESCED
    if 1 in forms:
        return QuicHeaderForm.LONG
    if 0 in forms:
        return QuicHeaderForm.SHORT
    return QuicHeaderForm.NONE


def is_e2_quic_aware_eligible(pkt: PacketRecord) -> bool:
    """Return True iff pkt survives E2_quic_aware (Spec 05 §3)."""
    if pkt.is_zero_payload or pkt.is_stun or pkt.is_dtls_handshake:
        return False
    tls_control_only: bool = (pkt.tls_record_mask & 0x08) == 0 and (
        pkt.has_tls_handshake_type or (pkt.tls_record_mask & 0x07) != 0
    )
    if tls_control_only:
        return False
    if pkt.quic_header_form in {QuicHeaderForm.LONG, QuicHeaderForm.COALESCED}:
        return False
    return True


@dataclass
class _FlowAccumulator:
    """Mutable per-flow accumulator used only during single-pass TSV parsing."""

    key: FlowKey
    ip_version: int
    first_ts: float
    last_ts_clamped: float
    prev_delta_us: int = 0
    tcp_syn_initiated: bool = False
    initiator_is_client: bool = False
    had_clock_jitter: bool = False
    total_packets: int = 0
    fwd_packets: int = 0
    rev_packets: int = 0
    total_ip_bytes: int = 0
    total_l4_payload_bytes: int = 0
    fwd_l4_payload_bytes: int = 0
    rev_l4_payload_bytes: int = 0
    max_ip_len: int = 0
    has_ip_fragment: bool = False
    packets: list[PacketRecord] = field(default_factory=list)


def extract_l3_l4_tuple(
    row: dict[str, str],
) -> tuple[int, str, str, int, bool, ProtocolName, int, int, int, int] | None:
    """Parse L3/L4 fields from one tshark TSV row; return None for ICMP or non-TCP/UDP packets."""
    protocols_set: set[str] = set(row.get("frame.protocols", "").lower().split(":"))
    if "icmp" in protocols_set or "icmpv6" in protocols_set:
        return None

    ip_src: str = _first_token(row.get("ip.src", ""))
    ip_dst: str = _first_token(row.get("ip.dst", ""))
    ipv6_src: str = _first_token(row.get("ipv6.src", ""))
    ipv6_dst: str = _first_token(row.get("ipv6.dst", ""))

    try:
        if ip_src and ip_dst:
            ip_version = 4
            src_ip = normalize_ip(ip_src)
            dst_ip = normalize_ip(ip_dst)
            ip_len = _parse_int(row.get("ip.len", ""), 0)
            is_frag = _parse_bool_flag(row.get("ip.flags.mf", "")) or (
                _parse_int(row.get("ip.frag_offset", ""), 0) > 0
            )
        elif ipv6_src and ipv6_dst:
            ip_version = 6
            src_ip = normalize_ip(ipv6_src)
            dst_ip = normalize_ip(ipv6_dst)
            ip_len = 40 + _parse_int(row.get("ipv6.plen", ""), 0)
            is_frag = "ipv6.fraghdr" in protocols_set
        else:
            return None
    except ValueError:
        return None

    tcp_sp: str = _first_token(row.get("tcp.srcport", ""))
    tcp_dp: str = _first_token(row.get("tcp.dstport", ""))
    udp_sp: str = _first_token(row.get("udp.srcport", ""))
    udp_dp: str = _first_token(row.get("udp.dstport", ""))

    if tcp_sp and tcp_dp:
        proto: ProtocolName = "TCP"
        src_port, dst_port = _parse_int(tcp_sp, 0), _parse_int(tcp_dp, 0)
        l4_payload_len = max(0, _parse_int(row.get("tcp.len", ""), 0))
        tcp_flags = _parse_int(row.get("tcp.flags", ""), 0)
    elif udp_sp and udp_dp:
        proto = "UDP"
        src_port, dst_port = _parse_int(udp_sp, 0), _parse_int(udp_dp, 0)
        l4_payload_len = max(0, _parse_int(row.get("udp.length", ""), 0) - 8)
        tcp_flags = 0
    else:
        return None

    return (ip_version, src_ip, dst_ip, ip_len, is_frag, proto, src_port, dst_port, l4_payload_len, tcp_flags)


def _finalize_accumulator(acc: _FlowAccumulator) -> BlindFlow:
    """Freeze a completed _FlowAccumulator into a canonical BlindFlow."""
    offload_clean: bool = acc.max_ip_len <= WIRE_MTU_BYTES and not acc.has_ip_fragment
    e2_count: int = sum(1 for pkt in acc.packets if is_e2_quic_aware_eligible(pkt))
    meets_n15: bool = (
        offload_clean and acc.tcp_syn_initiated and e2_count >= MIN_E2_QUIC_AWARE_PACKETS
    )
    fwd_ratio: float = acc.fwd_l4_payload_bytes / max(1, acc.total_l4_payload_bytes)
    duration_s: float = max(0.0, acc.last_ts_clamped - acc.first_ts)
    return BlindFlow(
        key=acc.key,
        ip_version=acc.ip_version,
        tcp_syn_initiated=acc.tcp_syn_initiated,
        initiator_is_client=acc.initiator_is_client,
        had_clock_jitter=acc.had_clock_jitter,
        total_packets=acc.total_packets,
        fwd_packets=acc.fwd_packets,
        rev_packets=acc.rev_packets,
        total_ip_bytes=acc.total_ip_bytes,
        total_l4_payload_bytes=acc.total_l4_payload_bytes,
        fwd_l4_payload_bytes=acc.fwd_l4_payload_bytes,
        rev_l4_payload_bytes=acc.rev_l4_payload_bytes,
        duration_s=duration_s,
        fwd_byte_ratio=fwd_ratio,
        max_ip_len=acc.max_ip_len,
        has_ip_fragment=acc.has_ip_fragment,
        offload_clean=offload_clean,
        e2_quic_aware_packets=e2_count,
        meets_n15_quota=meets_n15,
        packets=tuple(acc.packets),
    )


def _build_packet_record(
    row: dict[str, str],
    *,
    pkt_idx: int,
    delta_t_us: int,
    direction: int,
    l4_payload_len: int,
    ip_len: int,
    tcp_flags: int,
) -> PacketRecord:
    """Construct a single blind PacketRecord from one parsed TSV row."""
    tls_mask, first_tls_type, has_tls_hs = compute_tls_record_info(
        row.get("tls.record.content_type", ""),
        row.get("tls.handshake.type", ""),
    )
    protocols_set: set[str] = set(row.get("frame.protocols", "").lower().split(":"))
    has_stun_type: bool = bool(row.get("stun.type", "").strip())
    has_turn_channel: bool = bool(row.get("stun.channel", "").strip())
    # TURN ChannelData (0x4000..0x7FFF) carries encrypted SRTP media inside the stun dissector
    # with stun.channel set and stun.type empty; never exclude TURN ChannelData as STUN control.
    is_stun: bool = has_stun_type or ("stun" in protocols_set and not has_turn_channel)
    is_dtls_hs: bool = compute_dtls_handshake(
        row.get("dtls.record.content_type", ""),
        row.get("dtls.handshake.type", ""),
    )
    return PacketRecord(
        pkt_idx=pkt_idx,
        delta_t_us=delta_t_us,
        direction=direction,
        l4_payload_len=l4_payload_len,
        ip_len=ip_len,
        tcp_flags=tcp_flags,
        is_zero_payload=(l4_payload_len == 0),
        tls_record_mask=tls_mask,
        first_tls_record_type=first_tls_type,
        has_tls_handshake_type=has_tls_hs,
        is_stun=is_stun,
        is_dtls_handshake=is_dtls_hs,
        quic_header_form=parse_quic_header_form(row.get("quic.header_form", "")),
    )


def _update_flow_accumulator(
    acc: _FlowAccumulator,
    row: dict[str, str],
    *,
    pkt_ts: float,
    direction: int,
    ip_len: int,
    is_frag: bool,
    l4_payload_len: int,
    tcp_flags: int,
) -> None:
    """Update per-flow counters, monotonic delta_t_us, and first-100 packet slice."""
    raw_delta_us: int = round((pkt_ts - acc.first_ts) * 1_000_000)
    if raw_delta_us < acc.prev_delta_us:
        delta_t_us: int = acc.prev_delta_us
        acc.had_clock_jitter = True
    else:
        delta_t_us = raw_delta_us
        acc.prev_delta_us = delta_t_us
        if pkt_ts > acc.last_ts_clamped:
            acc.last_ts_clamped = pkt_ts

    acc.total_packets += 1
    if direction == 1:
        acc.fwd_packets += 1
        acc.fwd_l4_payload_bytes += l4_payload_len
    else:
        acc.rev_packets += 1
        acc.rev_l4_payload_bytes += l4_payload_len
    acc.total_ip_bytes += ip_len
    acc.total_l4_payload_bytes += l4_payload_len
    if ip_len > acc.max_ip_len:
        acc.max_ip_len = ip_len
    if is_frag:
        acc.has_ip_fragment = True

    if len(acc.packets) < MAX_PACKETS_PER_FLOW:
        acc.packets.append(
            _build_packet_record(
                row,
                pkt_idx=len(acc.packets),
                delta_t_us=delta_t_us,
                direction=direction,
                l4_payload_len=l4_payload_len,
                ip_len=ip_len,
                tcp_flags=tcp_flags,
            )
        )


def _anchor_direction(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    norm_local_ips: frozenset[str],
) -> tuple[int, str, int, str, int] | None:
    """Anchor packet direction and (client, remote) endpoints strictly to local_ips."""
    if src_ip in norm_local_ips:
        return (1, src_ip, src_port, dst_ip, dst_port)
    if dst_ip in norm_local_ips:
        return (-1, dst_ip, dst_port, src_ip, src_port)
    return None


def parse_blind_tsv_lines(
    lines: list[str],
    local_ips: frozenset[str],
    subnet_broadcasts: frozenset[str] = frozenset(),
    *,
    tshark_truncated_salvaged: bool = False,
) -> BlindExtractionResult:
    """Parse blind extractor TSV lines (strict split('\\t'), zero CSV quoting)."""
    norm_local_ips: frozenset[str] = frozenset(normalize_ip(ip) for ip in local_ips)
    norm_broadcasts: frozenset[str] = frozenset(normalize_ip(ip) for ip in subnet_broadcasts)
    if not lines:
        return BlindExtractionResult({}, 0, 0, tshark_truncated_salvaged=tshark_truncated_salvaged)

    headers: list[str] = lines[0].rstrip("\r\n").split("\t")
    accumulators: dict[FlowKey, _FlowAccumulator] = {}

    for raw_line in lines[1:]:
        parts: list[str] = raw_line.rstrip("\r\n").split("\t")
        if len(parts) < len(headers):
            parts.extend([""] * (len(headers) - len(parts)))
        row: dict[str, str] = dict(zip(headers, parts, strict=False))

        parsed = extract_l3_l4_tuple(row)
        if parsed is None:
            continue
        ip_version, src_ip, dst_ip, ip_len, is_frag, proto, sp, dp, l4_len, tcp_flags = parsed
        anchored = _anchor_direction(src_ip, sp, dst_ip, dp, norm_local_ips)
        if anchored is None:
            continue
        direction, client_ip, client_port, remote_ip, remote_port = anchored
        if is_excluded_ip(remote_ip, norm_broadcasts, exclude_private=False):
            continue
        try:
            pkt_ts: float = float(_first_token(row.get("frame.time_epoch", "")))
        except ValueError:
            continue

        key = FlowKey(proto, client_ip, client_port, remote_ip, remote_port)
        acc: _FlowAccumulator | None = accumulators.get(key)
        if acc is None:
            acc = _FlowAccumulator(
                key=key,
                ip_version=ip_version,
                first_ts=pkt_ts,
                last_ts_clamped=pkt_ts,
                tcp_syn_initiated=(proto == "UDP") or ((tcp_flags & 0x12) == 0x02),
                initiator_is_client=(direction == 1),
            )
            accumulators[key] = acc

        _update_flow_accumulator(
            acc,
            row,
            pkt_ts=pkt_ts,
            direction=direction,
            ip_len=ip_len,
            is_frag=is_frag,
            l4_payload_len=l4_len,
            tcp_flags=tcp_flags,
        )

    flows: dict[FlowKey, BlindFlow] = {k: _finalize_accumulator(v) for k, v in accumulators.items()}
    jumbo_count: int = sum(1 for f in flows.values() if f.max_ip_len > WIRE_MTU_BYTES)
    frag_count: int = sum(1 for f in flows.values() if f.has_ip_fragment)
    return BlindExtractionResult(
        flows=flows,
        rejected_jumbo_flows_count=jumbo_count,
        rejected_fragmented_flows_count=frag_count,
        tshark_truncated_salvaged=tshark_truncated_salvaged,
    )


def extract_blind_flows(
    pcap_path: Path,
    local_ips: frozenset[str],
    tshark_bin: Path,
    subnet_broadcasts: frozenset[str] = frozenset(),
) -> BlindExtractionResult:
    """Run blind 100-packet extraction on a local PCAP with zero Oracle inputs."""
    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")
    cmd: list[str] = build_extractor_tshark_cmd(tshark_bin, pcap_path)
    lines, salvaged = run_tshark_fields(cmd)
    return parse_blind_tsv_lines(
        lines,
        local_ips=local_ips,
        subnet_broadcasts=subnet_broadcasts,
        tshark_truncated_salvaged=salvaged,
    )
