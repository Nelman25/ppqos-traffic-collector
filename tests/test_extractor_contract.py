"""Acceptance tests for blind 100-packet extractor using scapy synthetic PCAPs + real tshark."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

from collector.extractor import (
    build_extractor_tshark_cmd,
    extract_blind_flows,
    is_e2_quic_aware_eligible,
    parse_blind_tsv_lines,
    parse_quic_header_form,
    run_tshark_fields,
)
from collector.schemas import (
    TSHARK_AGGREGATOR,
    FlowKey,
    PacketRecord,
    QuicHeaderForm,
)


def _require_tshark() -> Path:
    found: str | None = shutil.which("tshark")
    assert found is not None, "tshark must be installed to run extractor acceptance tests"
    return Path(found)


def _stun_binding_request() -> bytes:
    """Valid RFC 5389 STUN Binding Request (20 bytes)."""
    return struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, b"\x01" * 12)


def _dtls_client_hello_record() -> bytes:
    """Valid DTLS 1.2 Handshake ClientHello record (content_type=22, hs_type=1)."""
    ch_body: bytes = struct.pack("!H32sBBHHBB", 0xFEFD, b"\x11" * 32, 0, 0, 2, 0xC02F, 1, 0)
    hs_len: bytes = len(ch_body).to_bytes(3, "big")
    hs_hdr: bytes = struct.pack("!B3sH3s3s", 1, hs_len, 0, b"\x00\x00\x00", hs_len)
    return struct.pack("!BHH6sH", 22, 0xFEFD, 0, b"\x00" * 6, len(hs_hdr) + len(ch_body)) + hs_hdr + ch_body


def _tls_app_data_record(payload_size: int = 120) -> bytes:
    """Valid TLS 1.2/1.3 Application Data record (content_type=23)."""
    return struct.pack("!BHH", 23, 0x0303, payload_size) + (b"\xaa" * payload_size)


def _tls_handshake_record() -> bytes:
    """Valid TLS Handshake record (content_type=22, handshake_type=1 ClientHello stub)."""
    body: bytes = b"\x01\x00\x00\x04\x03\x03\x00\x00"
    return struct.pack("!BHH", 22, 0x0301, len(body)) + body


def test_extractor_tshark_command_disables_desegmentation(tmp_path: Path) -> None:
    cmd: list[str] = build_extractor_tshark_cmd(Path("/usr/bin/tshark"), tmp_path / "x.pcap")
    joined: str = " ".join(cmd)
    assert "tcp.desegment_tcp_streams:FALSE" in joined
    assert "tls.desegment_ssl_records:FALSE" in joined
    assert f"aggregator={TSHARK_AGGREGATOR}" in joined
    assert "sslkeys" not in joined


def test_scapy_pcap_with_real_tshark_contracts(tmp_path: Path) -> None:
    tshark_bin: Path = _require_tshark()
    pcap_path: Path = tmp_path / "synthetic.pcap"
    local_ip: str = "192.168.1.50"
    packets: list[Packet] = []
    base_ts: float = 1_700_000_000.0

    # Flow 1: Clean TCP TLS flow starting with SYN && !ACK, backward jitter, TLS HS + 16 app data
    p_syn = IP(src=local_ip, dst="142.250.199.255") / TCP(sport=50001, dport=443, flags="S", seq=100)
    p_syn.time = base_ts
    packets.append(p_syn)

    p_sa = IP(src="142.250.199.255", dst=local_ip) / TCP(sport=443, dport=50001, flags="SA", seq=200, ack=101)
    p_sa.time = base_ts + 0.010
    packets.append(p_sa)

    p_hs = IP(src=local_ip, dst="142.250.199.255") / TCP(sport=50001, dport=443, flags="PA", seq=101, ack=201) / Raw(_tls_handshake_record())
    p_hs.time = base_ts + 0.005  # Intentional backward clock step (Npcap jitter!)
    packets.append(p_hs)

    seq_num: int = 101 + len(_tls_handshake_record())
    for idx in range(16):
        app_rec: bytes = _tls_app_data_record(100)
        p_app = IP(src=local_ip, dst="142.250.199.255") / TCP(sport=50001, dport=443, flags="PA", seq=seq_num, ack=201) / Raw(app_rec)
        p_app.time = base_ts + 0.020 + idx * 0.010
        packets.append(p_app)
        seq_num += len(app_rec)

    # Flow 2: Mid-flow TCP without SYN (PA first) -> tcp_syn_initiated must be False
    p_mid = IP(src=local_ip, dst="93.184.216.34") / TCP(sport=50002, dport=443, flags="PA", seq=500, ack=600) / Raw(b"x" * 200)
    p_mid.time = base_ts + 1.0
    packets.append(p_mid)

    # Flow 3: Jumbo offload flow (ip_len > 1500) -> offload_clean=False, rejected_jumbo_flows_count
    p_jumbo = IP(src=local_ip, dst="1.1.1.1") / UDP(sport=50003, dport=443) / Raw(b"\x40" * 1600)
    p_jumbo.time = base_ts + 2.0
    packets.append(p_jumbo)

    # Flow 4: IP-fragmented flow (MF flag set) -> offload_clean=False, rejected_fragmented_flows_count
    p_frag = IP(src=local_ip, dst="8.8.8.8", flags="MF", frag=0) / UDP(sport=50004, dport=5350) / Raw(b"\x80" * 200)
    p_frag.time = base_ts + 3.0
    packets.append(p_frag)

    # Flow 5: WebRTC UDP flow with STUN + DTLS Handshake + SRTP (0x80 first byte!)
    p_stun = IP(src=local_ip, dst="74.125.250.10") / UDP(sport=50005, dport=19305) / Raw(_stun_binding_request())
    p_stun.time = base_ts + 4.0
    packets.append(p_stun)

    p_dtls = IP(src=local_ip, dst="74.125.250.10") / UDP(sport=50005, dport=19305) / Raw(_dtls_client_hello_record())
    p_dtls.time = base_ts + 4.01
    packets.append(p_dtls)

    # SRTP packet: byte 0 = 0x80 (bit 7 set!), MUST stay quic_header_form == "none"!
    p_srtp = IP(src="74.125.250.10", dst=local_ip) / UDP(sport=19305, dport=50005) / Raw(bytes([0x80, 0x6F]) + b"\x11" * 180)
    p_srtp.time = base_ts + 4.02
    packets.append(p_srtp)

    wrpcap(str(pcap_path), packets)

    res = extract_blind_flows(pcap_path, frozenset({local_ip}), tshark_bin)
    assert res.rejected_jumbo_flows_count == 1
    assert res.rejected_fragmented_flows_count == 1

    # Verify Flow 1 (clean TCP TLS + backward jitter + direction + l4_payload_len != ip_len)
    f1 = res.flows[FlowKey("TCP", local_ip, 50001, "142.250.199.255", 443)]
    assert f1.tcp_syn_initiated is True
    assert f1.initiator_is_client is True
    assert f1.had_clock_jitter is True
    assert f1.offload_clean is True
    assert f1.meets_n15_quota is True
    assert f1.e2_quic_aware_packets == 16
    assert f1.packets[0].direction == 1
    assert f1.packets[1].direction == -1
    assert f1.packets[2].delta_t_us == f1.packets[1].delta_t_us  # Monotonically clamped
    assert f1.packets[2].tls_record_mask == 0x04
    assert f1.packets[2].first_tls_record_type == 22
    assert f1.packets[3].tls_record_mask == 0x08
    assert f1.packets[3].first_tls_record_type == 23
    assert f1.packets[3].l4_payload_len == 105
    assert f1.packets[3].ip_len > f1.packets[3].l4_payload_len

    # Verify Flow 2 (mid-flow TCP without SYN)
    f2 = res.flows[FlowKey("TCP", local_ip, 50002, "93.184.216.34", 443)]
    assert f2.tcp_syn_initiated is False
    assert f2.meets_n15_quota is False

    # Verify Flow 3 & Flow 4 rejected
    f3 = res.flows[FlowKey("UDP", local_ip, 50003, "1.1.1.1", 443)]
    assert f3.offload_clean is False
    f4 = res.flows[FlowKey("UDP", local_ip, 50004, "8.8.8.8", 5350)]
    assert f4.offload_clean is False

    # Verify Flow 5 (WebRTC STUN + DTLS + SRTP 0x80 -> quic_header_form STRICTLY "none"!)
    f5 = res.flows[FlowKey("UDP", local_ip, 50005, "74.125.250.10", 19305)]
    assert f5.packets[0].is_stun is True
    assert f5.packets[1].is_dtls_handshake is True
    assert f5.packets[2].direction == -1
    assert f5.packets[2].quic_header_form == QuicHeaderForm.NONE
    assert f5.e2_quic_aware_packets == 1  # Only the SRTP packet survives E2_quic_aware


def test_quic_header_form_and_e2_quic_aware_excludes_long_and_coalesced() -> None:
    assert parse_quic_header_form("") == QuicHeaderForm.NONE
    assert parse_quic_header_form("1") == QuicHeaderForm.LONG
    assert parse_quic_header_form("0") == QuicHeaderForm.SHORT
    assert parse_quic_header_form(f"1{TSHARK_AGGREGATOR}0") == QuicHeaderForm.COALESCED

    def _pkt(qform: QuicHeaderForm) -> PacketRecord:
        return PacketRecord(
            pkt_idx=0,
            delta_t_us=0,
            direction=1,
            l4_payload_len=1200,
            ip_len=1228,
            tcp_flags=0,
            is_zero_payload=False,
            tls_record_mask=0,
            first_tls_record_type=0,
            has_tls_handshake_type=False,
            is_stun=False,
            is_dtls_handshake=False,
            quic_header_form=qform,
        )

    assert is_e2_quic_aware_eligible(_pkt(QuicHeaderForm.LONG)) is False
    assert is_e2_quic_aware_eligible(_pkt(QuicHeaderForm.COALESCED)) is False
    assert is_e2_quic_aware_eligible(_pkt(QuicHeaderForm.SHORT)) is True
    assert is_e2_quic_aware_eligible(_pkt(QuicHeaderForm.NONE)) is True


def test_tshark_exit_code_2_truncated_trailing_packet_salvages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample_stdout: str = (
        "frame.time_epoch\tframe.protocols\tip.src\tip.dst\tip.len\tip.flags.mf\tip.frag_offset\t"
        "ipv6.src\tipv6.dst\tipv6.plen\ttcp.srcport\ttcp.dstport\ttcp.len\ttcp.flags\t"
        "udp.srcport\tudp.dstport\tudp.length\ttls.record.content_type\ttls.handshake.type\t"
        "dtls.record.content_type\tdtls.handshake.type\tstun.type\tquic.header_form\n"
        "1700000000.0\teth:ip:udp:quic\t192.168.1.50\t142.250.199.10\t1228\t0\t0\t\t\t\t\t\t\t\t"
        "55000\t443\t1208\t\t\t\t\t\t0\n"
    )

    def _fake_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["tshark"],
            returncode=2,
            stdout=sample_stdout,
            stderr='tshark: The file "traffic.pcap" appears to have been cut short in the middle of a packet.\n',
        )

    monkeypatch.setattr("collector.extractor.subprocess.run", _fake_run)
    lines, salvaged = run_tshark_fields(["tshark"])
    assert salvaged is True
    res = parse_blind_tsv_lines(
        lines,
        local_ips=frozenset({"192.168.1.50"}),
        tshark_truncated_salvaged=salvaged,
    )
    assert res.tshark_truncated_salvaged is True
    assert len(res.flows) == 1


def test_turn_udp_channeldata_survives_e2_while_stun_control_excluded(tmp_path: Path) -> None:
    """TURN-UDP ChannelData (0x4000) SRTP media must NOT be marked is_stun=True."""
    tshark_bin: Path = _require_tshark()
    pcap_path: Path = tmp_path / "turn_udp_channeldata.pcap"
    local_ip: str = "192.168.1.15"
    turn_ip: str = "57.144.185.135"
    base_ts: float = 1_700_000_100.0
    packets: list[Packet] = []

    stun_alloc: bytes = struct.pack("!HHI12s", 0x0003, 0, 0x2112A442, b"\x12" * 12)
    stun_chbind: bytes = struct.pack("!HHI12s", 0x0009, 0, 0x2112A442, b"\x13" * 12)
    for idx, payload in enumerate((stun_alloc, stun_chbind)):
        pkt = IP(src=local_ip, dst=turn_ip) / UDP(sport=43245, dport=40003) / Raw(payload)
        pkt.time = base_ts + idx * 0.01
        packets.append(pkt)

    ch_data: bytes = struct.pack("!HH", 0x4000, 120) + b"\x80\x6f" + (b"\xbb" * 118)
    for idx in range(16):
        if idx % 2 == 0:
            pkt = IP(src=local_ip, dst=turn_ip) / UDP(sport=43245, dport=40003) / Raw(ch_data)
        else:
            pkt = IP(src=turn_ip, dst=local_ip) / UDP(sport=40003, dport=43245) / Raw(ch_data)
        pkt.time = base_ts + 0.1 + idx * 0.02
        packets.append(pkt)

    wrpcap(str(pcap_path), packets)
    res = extract_blind_flows(pcap_path, frozenset({local_ip}), tshark_bin)
    flow = res.flows[FlowKey("UDP", local_ip, 43245, turn_ip, 40003)]
    assert flow.packets[0].is_stun is True
    assert flow.packets[1].is_stun is True
    assert all(p.is_stun is False for p in flow.packets[2:])
    assert all(p.quic_header_form == QuicHeaderForm.NONE for p in flow.packets[2:])
    assert flow.e2_quic_aware_packets == 16
    assert flow.meets_n15_quota is True


def test_icmp_embedded_udp_skipped_and_ipv6_clean_vs_fragmented(tmp_path: Path) -> None:
    """ICMP error packets quoting UDP must be skipped; IPv6 clean passes while IPv6 frag fails."""
    tshark_bin: Path = _require_tshark()
    pcap_path: Path = tmp_path / "icmp_and_v6.pcap"
    local_v4: str = "192.168.1.50"
    local_v6: str = "2001:db8::10"
    base_ts: float = 1_700_000_200.0
    packets: list[Packet] = []

    # ICMP Port Unreachable quoting an inner UDP packet -> must NOT create a bogus UDP flow
    inner = IP(src=local_v4, dst="74.125.250.10") / UDP(sport=50005, dport=19305) / Raw(b"hello")
    p_icmp = IP(src="74.125.250.10", dst=local_v4) / ICMP(type=3, code=3) / inner
    p_icmp.time = base_ts
    packets.append(p_icmp)

    # Clean IPv6 UDP flow
    p_v6 = IPv6(src=local_v6, dst="2606:4700::1") / UDP(sport=51000, dport=443) / Raw(b"\x40" * 120)
    p_v6.time = base_ts + 0.1
    packets.append(p_v6)

    # Fragmented IPv6 flow (2 fragments with IPv6ExtHdrFragment) -> must not pass as clean
    p_v6_f1 = (
        IPv6(src=local_v6, dst="2606:4700::2")
        / IPv6ExtHdrFragment(offset=0, m=1, id=42)
        / UDP(sport=51001, dport=443)
        / Raw(b"\x40" * 40)
    )
    p_v6_f1.time = base_ts + 0.2
    packets.append(p_v6_f1)

    wrpcap(str(pcap_path), packets)
    res = extract_blind_flows(pcap_path, frozenset({local_v4, local_v6}), tshark_bin)
    assert all(k.remote_ip != "74.125.250.10" for k in res.flows)
    v6_flow = res.flows[FlowKey("UDP", local_v6, 51000, "2606:4700::1", 443)]
    assert v6_flow.ip_version == 6
    assert v6_flow.offload_clean is True
    assert v6_flow.packets[0].ip_len == 40 + 8 + 120
    assert v6_flow.packets[0].l4_payload_len == 120

    # Also test IPv6 fragment header flag directly via TSV row (e.g., first frag carrying UDP)
    frag_lines: list[str] = [
        "frame.time_epoch\tframe.protocols\tipv6.src\tipv6.dst\tipv6.plen\tudp.srcport\tudp.dstport\tudp.length",
        f"1700000201.0\teth:ipv6:ipv6.fraghdr:udp\t{local_v6}\t2606:4700::2\t120\t51001\t443\t112",
    ]
    frag_res = parse_blind_tsv_lines(frag_lines, frozenset({local_v6}))
    frag_flow = frag_res.flows[FlowKey("UDP", local_v6, 51001, "2606:4700::2", 443)]
    assert frag_flow.has_ip_fragment is True
    assert frag_flow.offload_clean is False
    assert frag_res.rejected_fragmented_flows_count == 1


def test_flow_truncates_at_100_packets_server_init_and_combined_tls_record() -> None:
    """Flows >100 packets cap packets tuple at 100 while counting all packets/bytes accurately."""
    local_ip: str = "192.168.1.50"
    remote_ip: str = "93.184.216.34"
    header: str = (
        "frame.time_epoch\tframe.protocols\tip.src\tip.dst\tip.len\tip.flags.mf\tip.frag_offset\t"
        "tcp.srcport\ttcp.dstport\ttcp.len\ttcp.flags\ttls.record.content_type\ttls.handshake.type"
    )
    lines: list[str] = [header]
    # Packet 0 from server -> initiator_is_client == False; combined TLS 22 + 23 -> mask 0x0C (eligible!)
    for idx in range(130):
        ts = 1700000300.0 + idx * 0.01
        src, dst, sp, dp = (remote_ip, local_ip, "443", "52000") if idx == 0 else (local_ip, remote_ip, "52000", "443")
        flags = "0x0002" if idx == 0 else "0x0018"
        tls_ct = f"22{TSHARK_AGGREGATOR}23" if idx == 1 else "23"
        tls_hs = "1" if idx == 1 else ""
        lines.append(f"{ts}\teth:ip:tcp:tls\t{src}\t{dst}\t240\t0\t0\t{sp}\t{dp}\t200\t{flags}\t{tls_ct}\t{tls_hs}")

    res = parse_blind_tsv_lines(lines, frozenset({local_ip}))
    flow = res.flows[FlowKey("TCP", local_ip, 52000, remote_ip, 443)]
    assert flow.initiator_is_client is False
    assert flow.total_packets == 130
    assert flow.total_l4_payload_bytes == 130 * 200
    assert len(flow.packets) == 100
    assert flow.packets[1].tls_record_mask == 0x0C
    assert flow.packets[1].first_tls_record_type == 22
    assert is_e2_quic_aware_eligible(flow.packets[1]) is True
    assert flow.e2_quic_aware_packets == 100
