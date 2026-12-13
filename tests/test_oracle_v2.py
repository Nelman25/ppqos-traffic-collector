"""Acceptance tests for Offline Oracle v2 rules, about:webrtc + TURN, Zoom wss, and congestion."""

from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

from collector.oracle import (
    Http3FieldPlan,
    build_oracle_tshark_cmd,
    extract_oracle_signals,
    grade_flows_from_signals,
    parse_chrome_webrtc_internals,
    parse_firefox_about_webrtc,
    parse_oracle_tsv_lines,
    parse_webrtc_dump,
    probe_tshark_http3_fields,
    run_oracle_grading,
    run_rfc7983_crosscheck,
)
from collector.schemas import (
    BACKGROUND_CONGESTION_BYTES,
    TSHARK_AGGREGATOR,
    AppPreset,
    BlindExtractionResult,
    BlindFlow,
    FlowKey,
    OracleEvidenceCode,
    QosClass,
    Stratum,
    WebrtcIceMatch,
    WebrtcTransport,
    is_excluded_ip,
)


def _make_flow(
    key: FlowKey,
    *,
    fwd_packets: int = 100,
    rev_packets: int = 100,
    fwd_bytes: int = 100_000,
    rev_bytes: int = 100_000,
    duration_s: float = 25.0,
) -> BlindFlow:
    total_packets: int = fwd_packets + rev_packets
    total_l4: int = fwd_bytes + rev_bytes
    return BlindFlow(
        key=key,
        ip_version=6 if ":" in key.remote_ip else 4,
        tcp_syn_initiated=True,
        initiator_is_client=True,
        had_clock_jitter=False,
        total_packets=total_packets,
        fwd_packets=fwd_packets,
        rev_packets=rev_packets,
        total_ip_bytes=total_l4 + total_packets * 40,
        total_l4_payload_bytes=total_l4,
        fwd_l4_payload_bytes=fwd_bytes,
        rev_l4_payload_bytes=rev_bytes,
        duration_s=duration_s,
        fwd_byte_ratio=fwd_bytes / max(1, total_l4),
        max_ip_len=1400,
        has_ip_fragment=False,
        offload_clean=True,
        e2_quic_aware_packets=20,
        meets_n15_quota=True,
        packets=(),
    )


def _tsv_header_and_row(row_map: dict[str, str], use_direct: bool = True) -> list[str]:
    cols: list[str] = [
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
    ]
    if use_direct:
        cols.extend(
            [
                "http3.headers.authority",
                "http3.headers.path",
                "http3.headers.method",
                "http3.headers.content_type",
                "http3.headers.content_disposition",
            ]
        )
    else:
        cols.extend(["http3.header.header.name", "http3.headers.header.value"])
    return ["\t".join(cols), "\t".join(row_map.get(c, "") for c in cols)]


def test_public_ip_ending_in_255_is_not_excluded_and_no_global_udp_payload(tmp_path: Path) -> None:
    assert is_excluded_ip("142.250.199.255") is False
    assert is_excluded_ip("255.255.255.255") is True
    assert is_excluded_ip("192.168.1.50", exclude_private=True) is True
    assert is_excluded_ip("127.0.0.1") is True

    tshark_bin: str | None = shutil.which("tshark")
    assert tshark_bin is not None
    plan: Http3FieldPlan = probe_tshark_http3_fields(Path(tshark_bin))
    cmd: list[str] = build_oracle_tshark_cmd(Path(tshark_bin), tmp_path / "x.pcap", None, plan)
    assert "udp.payload" not in cmd


def test_unit_separator_quote_none_and_gstatic_bulk_denylist() -> None:
    local_ip: str = "192.168.1.50"
    font_key = FlowKey("UDP", local_ip, 51000, "142.250.199.10", 443)
    plan = Http3FieldPlan(
        use_direct_fields=False,
        fields=("http3.header.header.name", "http3.headers.header.value"),
    )
    # Generic HTTP/3 headers with comma in Date AND quotes in filename="font.woff2"
    names: str = TSHARK_AGGREGATOR.join([":authority", "date", "content-disposition"])
    values: str = TSHARK_AGGREGATOR.join(
        [
            "fonts.gstatic.com",
            "Mon, 07 Dec 2026 12:00:00 GMT",
            'attachment; filename="font.woff2"',
        ]
    )
    lines = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "142.250.199.10",
            "udp.srcport": "51000",
            "udp.dstport": "443",
            "http3.header.header.name": names,
            "http3.headers.header.value": values,
        },
        use_direct=False,
    )
    signals = parse_oracle_tsv_lines(lines, frozenset({local_ip}), plan)
    sig = signals.flows[font_key]
    assert 'attachment; filename="font.woff2"' in sig.content_dispositions

    blind = BlindExtractionResult(
        flows={font_key: _make_flow(font_key, fwd_bytes=10_000, rev_bytes=1_000_000)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    result = grade_flows_from_signals(
        app_preset=AppPreset.GOOGLE_DRIVE,
        blind_result=blind,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert result.grades[font_key].stratum != Stratum.PRIMARY_TARGET


def test_spotify_mime_denylist_and_ph_akamai_audio_pass() -> None:
    local_ip: str = "192.168.1.50"
    js_key = FlowKey("TCP", local_ip, 52001, "104.18.1.10", 443)
    img_key = FlowKey("TCP", local_ip, 52002, "104.18.1.11", 443)
    aud_key = FlowKey("TCP", local_ip, 52003, "23.45.67.89", 443)

    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    header = _tsv_header_and_row({}, use_direct=True)[0]
    row_js = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "104.18.1.10",
            "tcp.srcport": "52001",
            "tcp.dstport": "443",
            "http2.headers.authority": "open.spotifycdn.com",
            "http2.headers.content_type": "application/javascript; charset=utf-8",
        }
    )[1]
    row_img = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "104.18.1.11",
            "tcp.srcport": "52002",
            "tcp.dstport": "443",
            "http2.headers.authority": "i.scdn.co",
            "http2.headers.content_type": "image/jpeg",
        }
    )[1]
    row_aud = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "23.45.67.89",
            "tcp.srcport": "52003",
            "tcp.dstport": "443",
            "http2.headers.authority": "audio-ak-spotify-com.akamaized.net",
            "http2.headers.content_type": "application/octet-stream",
        }
    )[1]

    signals = parse_oracle_tsv_lines([header, row_js, row_img, row_aud], frozenset({local_ip}), plan)
    blind = BlindExtractionResult(
        flows={
            js_key: _make_flow(js_key, fwd_bytes=10_000, rev_bytes=3_500_000),
            img_key: _make_flow(img_key, fwd_bytes=10_000, rev_bytes=500_000),
            aud_key: _make_flow(aud_key, fwd_bytes=10_000, rev_bytes=1_500_000),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res = grade_flows_from_signals(
        app_preset=AppPreset.SPOTIFY,
        blind_result=blind,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res.grades[js_key].stratum == Stratum.ANCILLARY_APP
    assert res.grades[img_key].stratum == Stratum.ANCILLARY_APP
    assert res.grades[aud_key].stratum == Stratum.PRIMARY_TARGET
    assert res.grades[aud_key].oracle_evidence_code == OracleEvidenceCode.MM_SPOTIFY_AUDIO_CDN


def test_google_drive_and_onedrive_bulk_upload_rules() -> None:
    local_ip: str = "192.168.1.50"
    drive_key = FlowKey("UDP", local_ip, 53001, "142.250.199.20", 443)
    od_key = FlowKey("TCP", local_ip, 53002, "13.107.42.14", 443)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())

    lines_drive = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "142.250.199.20",
            "udp.srcport": "53001",
            "udp.dstport": "443",
            "http3.headers.authority": "clients6.google.com",
            "http3.headers.path": "/upload/drive/v3/files?uploadType=resumable",
        }
    )
    sig_drive = parse_oracle_tsv_lines(lines_drive, frozenset({local_ip}), plan)
    blind_drive = BlindExtractionResult(
        flows={drive_key: _make_flow(drive_key, fwd_bytes=10_000_000, rev_bytes=50_000)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_drive = grade_flows_from_signals(
        app_preset=AppPreset.GOOGLE_DRIVE,
        blind_result=blind_drive,
        signals=sig_drive,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_drive.grades[drive_key].stratum == Stratum.PRIMARY_TARGET
    assert res_drive.grades[drive_key].oracle_evidence_code == OracleEvidenceCode.BULK_GDRIVE_UPLOAD_API

    lines_od = _tsv_header_and_row(
        {
            "ip.src": local_ip,
            "ip.dst": "13.107.42.14",
            "tcp.srcport": "53002",
            "tcp.dstport": "443",
            "http2.headers.authority": "contoso.sharepoint.com",
            "http2.headers.method": "PUT",
            "http2.headers.path": "/_api/v2.0/drives/123/items/abc/uploadSession",
        }
    )
    sig_od = parse_oracle_tsv_lines(lines_od, frozenset({local_ip}), plan)
    blind_od = BlindExtractionResult(
        flows={od_key: _make_flow(od_key, fwd_bytes=12_000_000, rev_bytes=60_000)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_od = grade_flows_from_signals(
        app_preset=AppPreset.MS_TEAMS_FILES,
        blind_result=blind_od,
        signals=sig_od,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_od.grades[od_key].stratum == Stratum.PRIMARY_TARGET
    assert res_od.grades[od_key].oracle_evidence_code == OracleEvidenceCode.BULK_ONEDRIVE_UPLOAD_SESSION

    # 2026 Google Drive web HTTP/3 upload on drivefrontend-pa.clients6.google.com/upload/v1/items:upload
    gd26_up = FlowKey("UDP", local_ip, 54020, "142.250.199.10", 443)
    gd26_preflight = FlowKey("UDP", local_ip, 54021, "142.250.199.10", 443)
    gd26_log = FlowKey("UDP", local_ip, 54022, "142.250.199.11", 443)
    gd26_dl = FlowKey("UDP", local_ip, 54023, "142.250.199.12", 443)
    plan_h3 = Http3FieldPlan(use_direct_fields=True, fields=())
    lines_gd26 = [
        "ip.src\tip.dst\tudp.srcport\tudp.dstport\thttp3.headers.authority\thttp3.headers.path\thttp3.headers.method\thttp3.headers.content_disposition",
        f"{local_ip}\t142.250.199.10\t54020\t443\tdrivefrontend-pa.clients6.google.com\t/upload/v1/items:upload?uploadType=resumable\tPUT\t",
        f"{local_ip}\t142.250.199.10\t54021\t443\tdrivefrontend-pa.clients6.google.com\t/upload/v1/items:upload\tOPTIONS\t",
        f"{local_ip}\t142.250.199.11\t54022\t443\tplay.google.com\t/log\tPOST\t",
        f"142.250.199.12\t{local_ip}\t443\t54023\tdoc-08-4g-docs.googleusercontent.com\t/docs/securesc/abc\tGET\tattachment; filename=\"test.bin\"",
    ]
    sig_gd26 = parse_oracle_tsv_lines(lines_gd26, frozenset({local_ip}), plan_h3)
    blind_gd26 = BlindExtractionResult(
        flows={
            gd26_up: _make_flow(gd26_up, fwd_bytes=22_000_000, rev_bytes=400_000),
            gd26_preflight: _make_flow(gd26_preflight, fwd_bytes=18_000, rev_bytes=12_000),
            gd26_log: _make_flow(gd26_log, fwd_bytes=600_000, rev_bytes=20_000),
            gd26_dl: _make_flow(gd26_dl, fwd_bytes=50_000, rev_bytes=20_000_000),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_gd26 = grade_flows_from_signals(
        app_preset=AppPreset.GOOGLE_DRIVE,
        blind_result=blind_gd26,
        signals=sig_gd26,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_gd26.grades[gd26_up].stratum == Stratum.PRIMARY_TARGET
    assert res_gd26.grades[gd26_up].oracle_evidence_code == OracleEvidenceCode.BULK_GDRIVE_UPLOAD_API
    assert res_gd26.grades[gd26_preflight].stratum == Stratum.ANCILLARY_APP
    assert res_gd26.grades[gd26_log].stratum == Stratum.ANCILLARY_APP
    assert res_gd26.grades[gd26_dl].stratum == Stratum.PRIMARY_TARGET
    assert res_gd26.grades[gd26_dl].oracle_evidence_code == OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT


def test_about_webrtc_direct_udp_turn_tcp_tls_and_duration_floors(tmp_path: Path) -> None:
    html_content: str = """
    <html><body>
      <table>
        <tr>
          <th data-l10n-id="about-webrtc-ice-state">State</th>
          <th data-l10n-id="about-webrtc-ice-pair-nominated">Nominated</th>
          <th data-l10n-id="about-webrtc-local-candidate">Local</th>
          <th data-l10n-id="about-webrtc-remote-candidate">Remote</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-sent">Sent</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-received">Recv</th>
        </tr>
        <tr>
          <td>succeeded</td>
          <td>true</td>
          <td>192.168.1.50:54001/udp(host)</td>
          <td>74.125.250.10:19305/udp(srflx)</td>
          <td>120,000</td>
          <td>180,000</td>
        </tr>
        <tr>
          <td>succeeded</td>
          <td>true</td>
          <td>203.0.113.5:49000/udp(relay) turns:relay.meet.google.com:443?transport=tcp rel-port 54002</td>
          <td>198.51.100.77:55555/udp(peer)</td>
          <td>95,000</td>
          <td>110,000</td>
        </tr>
      </table>
    </body></html>
    """
    html_path: Path = tmp_path / "about_webrtc.html"
    html_path.write_text(html_content, encoding="utf-8")
    matches = parse_firefox_about_webrtc(html_path)
    assert len(matches) == 2
    assert matches[0].is_relay is False
    assert matches[1].is_relay is True
    assert matches[1].local_port == 54002

    local_ip: str = "192.168.1.50"
    udp_key = FlowKey("UDP", local_ip, 54001, "74.125.250.10", 19305)
    turn_key = FlowKey("TCP", local_ip, 54002, "142.250.200.55", 443)
    short_key = FlowKey("UDP", local_ip, 54099, "74.125.250.10", 19305)

    # DNS resolves relay.meet.google.com -> 142.250.200.55
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    dns_lines = _tsv_header_and_row(
        {
            "ip.src": "192.168.1.1",
            "ip.dst": local_ip,
            "udp.srcport": "53",
            "udp.dstport": "44444",
            "dns.qry.name": "relay.meet.google.com",
            "dns.a": "142.250.200.55",
        }
    )
    signals = parse_oracle_tsv_lines(dns_lines, frozenset({local_ip}), plan)
    blind = BlindExtractionResult(
        flows={
            udp_key: _make_flow(udp_key, duration_s=30.0),
            turn_key: _make_flow(turn_key, duration_s=30.0),
            short_key: _make_flow(short_key, duration_s=5.0),  # Too short (< 15s)!
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res = grade_flows_from_signals(
        app_preset=AppPreset.GOOGLE_MEET,
        blind_result=blind,
        signals=signals,
        ice_matches=matches,
        idle_remote_ips=frozenset(),
    )
    assert res.grades[udp_key].stratum == Stratum.PRIMARY_TARGET
    assert res.grades[udp_key].webrtc_transport == WebrtcTransport.UDP
    assert res.grades[turn_key].stratum == Stratum.PRIMARY_TARGET
    assert res.grades[turn_key].webrtc_transport == WebrtcTransport.TURN_TCP_TLS
    assert res.grades[short_key].stratum != Stratum.PRIMARY_TARGET

    # Discord Web fallback uses the exact same about:webrtc rules
    res_discord = grade_flows_from_signals(
        app_preset=AppPreset.DISCORD_WEB,
        blind_result=blind,
        signals=signals,
        ice_matches=matches,
        idle_remote_ips=frozenset(),
    )
    assert res_discord.grades[udp_key].stratum == Stratum.PRIMARY_TARGET

    # Missing about:webrtc voids WebRTC runs
    voided = run_oracle_grading(
        pcap_path=tmp_path / "dummy.pcap",
        sslkeylog_path=None,
        webrtc_html_path=None,
        app_preset=AppPreset.GOOGLE_MEET,
        blind_result=blind,
        idle_remote_ips=frozenset(),
        tshark_bin=Path("/usr/bin/tshark"),
    )
    assert voided.void_reason is not None


def test_zoom_wss_and_background_congestion_policy() -> None:
    local_ip: str = "192.168.1.50"
    zoom_key = FlowKey("TCP", local_ip, 55001, "170.114.10.20", 443)
    steam_key = FlowKey("TCP", local_ip, 55002, "162.254.192.10", 443)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    lines = _tsv_header_and_row(
        {
            "frame.protocols": "eth:ip:tcp:tls:websocket",
            "ip.src": local_ip,
            "ip.dst": "170.114.10.20",
            "tcp.srcport": "55001",
            "tcp.dstport": "443",
            "tls.handshake.extensions_server_name": "rwg.zoom.us",
            "websocket.opcode": "2",
        }
    )
    signals = parse_oracle_tsv_lines(lines, frozenset({local_ip}), plan)
    blind_clean = BlindExtractionResult(
        flows={zoom_key: _make_flow(zoom_key, fwd_bytes=120_000, rev_bytes=150_000, duration_s=30.0)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_clean = grade_flows_from_signals(
        app_preset=AppPreset.ZOOM_WEB,
        blind_result=blind_clean,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_clean.grades[zoom_key].stratum == Stratum.PRIMARY_TARGET
    assert res_clean.grades[zoom_key].webrtc_transport == WebrtcTransport.ZOOM_WSS_TCP
    assert res_clean.grades[zoom_key].oracle_evidence_code == OracleEvidenceCode.RT_ZOOM_DECRYPTED_WSS_BIDIR
    assert res_clean.void_reason is None

    # Add > 25 MB unattributed_other flow -> auto-voids Real-Time, warns+saves Multimedia/Bulk
    blind_congested = BlindExtractionResult(
        flows={
            zoom_key: _make_flow(zoom_key, fwd_bytes=120_000, rev_bytes=150_000, duration_s=30.0),
            steam_key: _make_flow(
                steam_key, fwd_bytes=100_000, rev_bytes=BACKGROUND_CONGESTION_BYTES + 1024
            ),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_rt_cong = grade_flows_from_signals(
        app_preset=AppPreset.ZOOM_WEB,
        blind_result=blind_congested,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_rt_cong.background_congestion_detected is True
    assert res_rt_cong.void_reason is not None

    # Same > 25 MB unattributed_other during Multimedia -> sets flag but does NOT auto-void
    res_mm_cong = grade_flows_from_signals(
        app_preset=AppPreset.YOUTUBE,
        blind_result=blind_congested,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert res_mm_cong.background_congestion_detected is True
    assert res_mm_cong.void_reason is None
    assert QosClass.MULTIMEDIA.value == "Multimedia-Streaming"


def test_oracle_tshark_command_runs_cleanly_on_real_tshark(tmp_path: Path) -> None:
    tshark_bin_str: str | None = shutil.which("tshark")
    assert tshark_bin_str is not None
    tshark_bin = Path(tshark_bin_str)

    pcap_path: Path = tmp_path / "http1_sample.pcap"
    local_ip: str = "192.168.1.50"
    remote_ip: str = "93.184.216.34"
    http_resp: bytes = (
        b"HTTP/1.1 200 OK\r\n"
        b'Content-Disposition: attachment; filename="archive.zip"\r\n'
        b"Content-Type: application/zip\r\n"
        b"Content-Length: 4\r\n\r\nTEST"
    )
    pkt_req = (
        IP(src=local_ip, dst=remote_ip)
        / TCP(sport=56001, dport=80, flags="PA", seq=1, ack=1)
        / Raw(b"GET /archive.zip HTTP/1.1\r\nHost: mirror.example.org\r\n\r\n")
    )
    pkt_resp = (
        IP(src=remote_ip, dst=local_ip)
        / TCP(sport=80, dport=56001, flags="PA", seq=1, ack=60)
        / Raw(http_resp)
    )
    wrpcap(str(pcap_path), [pkt_req, pkt_resp])

    plan: Http3FieldPlan = probe_tshark_http3_fields(tshark_bin)
    cmd: list[str] = build_oracle_tshark_cmd(tshark_bin, pcap_path, None, plan)
    assert "http.content_disposition" not in cmd
    assert "http.response.line" in cmd

    signals = extract_oracle_signals(
        pcap_path=pcap_path,
        sslkeylog_path=None,
        tshark_bin=tshark_bin,
        field_plan=plan,
        local_ips=frozenset({local_ip}),
    )
    flow_key = FlowKey("TCP", local_ip, 56001, remote_ip, 80)
    assert flow_key in signals.flows
    assert any("attachment" in d for d in signals.flows[flow_key].content_dispositions)

    blind = BlindExtractionResult(
        flows={flow_key: _make_flow(flow_key, fwd_bytes=1_000, rev_bytes=1_500_000)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    graded = grade_flows_from_signals(
        app_preset=AppPreset.PUBLIC_DOWNLOADS,
        blind_result=blind,
        signals=signals,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert graded.grades[flow_key].stratum == Stratum.PRIMARY_TARGET
    assert graded.grades[flow_key].oracle_evidence_code == OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT


def test_real_firefox_about_webrtc_nominated_ipv6_and_relay_tls(tmp_path: Path) -> None:
    """Matches exact column l10n IDs & candidateToString() format from Firefox aboutWebrtc.mjs."""
    html_content: str = """
    <html><body>
      <table>
        <tr>
          <th data-l10n-id="about-webrtc-ice-state">ICE State</th>
          <th data-l10n-id="about-webrtc-nominated">Nominated</th>
          <th data-l10n-id="about-webrtc-selected">Selected</th>
          <th data-l10n-id="about-webrtc-local-candidate">Local Candidate</th>
          <th data-l10n-id="about-webrtc-remote-candidate">Remote Candidate</th>
          <th data-l10n-id="about-webrtc-ice-component-id">Component ID</th>
          <th data-l10n-id="about-webrtc-priority">Priority</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-sent">Bytes Sent</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-received">Bytes Received</th>
        </tr>
        <tr>
          <td>succeeded</td>
          <td>true</td>
          <td>true</td>
          <td>2001:4450:1234::5:54321/udp(host) [non-proxied]</td>
          <td>2404:6800:4005:80b::200e:19305/udp(srflx)</td>
          <td>1</td>
          <td>9115005270282338815</td>
          <td>250000</td>
          <td>310000</td>
        </tr>
        <tr>
          <td>succeeded</td>
          <td>true</td>
          <td>false</td>
          <td>203.0.113.9:49111/udp(relay-tls) [non-proxied]</td>
          <td>198.51.100.22:50000/udp(prflx)</td>
          <td>1</td>
          <td>1000</td>
          <td>80000</td>
          <td>90000</td>
        </tr>
      </table>
    </body></html>
    """
    html_path: Path = tmp_path / "aboutWebrtc.html"
    html_path.write_text(html_content, encoding="utf-8")
    matches = parse_firefox_about_webrtc(html_path)
    assert len(matches) == 2

    assert matches[0].is_relay is False
    assert matches[0].remote_ip == "2404:6800:4005:80b::200e"
    assert matches[0].remote_port == 19305
    assert matches[0].transport_proto == "UDP"

    assert matches[1].is_relay is True
    assert matches[1].transport_proto == "TCP"


def test_chrome_webrtc_internals_json_parser_direct_udp_and_turn_tls(tmp_path: Path) -> None:
    dump_payload: dict[str, object] = {
        "PeerConnections": {
            "999-1": {
                "stats": {
                    "CP1-bytesSent": {"statsType": "candidate-pair", "values": "[0, 140000]"},
                    "CP1-bytesReceived": {"statsType": "candidate-pair", "values": "[0, 190000]"},
                    "CP1-nominated": {"statsType": "candidate-pair", "values": "[false, true]"},
                    "CP1-state": {"statsType": "candidate-pair", "values": '["succeeded"]'},
                    "CP1-localCandidateId": {"statsType": "candidate-pair", "values": '["LC1"]'},
                    "CP1-remoteCandidateId": {"statsType": "candidate-pair", "values": '["RC1"]'},
                    "LC1-ip": {"statsType": "local-candidate", "values": '["192.168.1.50"]'},
                    "LC1-port": {"statsType": "local-candidate", "values": "[55100]"},
                    "LC1-candidateType": {"statsType": "local-candidate", "values": '["host"]'},
                    "LC1-protocol": {"statsType": "local-candidate", "values": '["udp"]'},
                    "RC1-ip": {"statsType": "remote-candidate", "values": '["157.240.1.35"]'},
                    "RC1-port": {"statsType": "remote-candidate", "values": "[3478]"},
                    "CP2-bytesSent": {"statsType": "candidate-pair", "values": "[85000]"},
                    "CP2-bytesReceived": {"statsType": "candidate-pair", "values": "[92000]"},
                    "CP2-nominated": {"statsType": "candidate-pair", "values": "[true]"},
                    "CP2-localCandidateId": {"statsType": "candidate-pair", "values": '["LC2"]'},
                    "CP2-remoteCandidateId": {"statsType": "candidate-pair", "values": '["RC2"]'},
                    "LC2-candidateType": {"statsType": "local-candidate", "values": '["relay"]'},
                    "LC2-relayProtocol": {"statsType": "local-candidate", "values": '["tls"]'},
                    "LC2-relatedPort": {"statsType": "local-candidate", "values": "[55101]"},
                    "LC2-url": {
                        "statsType": "local-candidate",
                        "values": '["turns:relay.fb.com:443?transport=tcp"]',
                    },
                    "RC2-ip": {"statsType": "remote-candidate", "values": '["198.51.100.8"]'},
                    "RC2-port": {"statsType": "remote-candidate", "values": "[50000]"},
                }
            }
        }
    }
    dump_path: Path = tmp_path / "webrtc_internals_dump.txt"
    dump_path.write_text(json.dumps(dump_payload), encoding="utf-8")

    matches = parse_chrome_webrtc_internals(dump_path)
    assert len(matches) == 2
    assert parse_webrtc_dump(dump_path) == matches

    direct = next(m for m in matches if not m.is_relay)
    assert direct.remote_ip == "157.240.1.35"
    assert direct.remote_port == 3478
    assert direct.bytes_sent == 140000
    assert direct.transport_proto == "UDP"

    relay = next(m for m in matches if m.is_relay)
    assert relay.local_port is None
    assert relay.transport_proto == "TCP"
    assert relay.turn_url == "turns:relay.fb.com:443?transport=tcp"


def test_chrome_webrtc_internals_gz_and_srflx_stun_url(tmp_path: Path) -> None:
    """Real Chromium .gz dumps: srflx stun: URLs stay direct UDP; relay ignores NAT relatedPort."""
    dump_payload: dict[str, object] = {
        "PeerConnections": {
            "2026-1": {
                "rtcConfiguration": (
                    '{"iceServers":[{"urls":["stun:stun.fbsbx.com:3478"]},'
                    '{"urls":["turn:57.144.185.135:8080?transport=tcp"]}]}'
                ),
                "stats": {
                    "CP_SRFLX-bytesSent": {"statsType": "candidate-pair", "values": "[250000]"},
                    "CP_SRFLX-bytesReceived": {"statsType": "candidate-pair", "values": "[310000]"},
                    "CP_SRFLX-nominated": {"statsType": "candidate-pair", "values": "[true]"},
                    "CP_SRFLX-state": {"statsType": "candidate-pair", "values": '["succeeded"]'},
                    "CP_SRFLX-localCandidateId": {"statsType": "candidate-pair", "values": '["LC_SRFLX"]'},
                    "CP_SRFLX-remoteCandidateId": {"statsType": "candidate-pair", "values": '["RC_SRFLX"]'},
                    "LC_SRFLX-candidateType": {"statsType": "local-candidate", "values": '["srflx"]'},
                    "LC_SRFLX-protocol": {"statsType": "local-candidate", "values": '["udp"]'},
                    "LC_SRFLX-relatedPort": {"statsType": "local-candidate", "values": "[43245]"},
                    "LC_SRFLX-url": {
                        "statsType": "local-candidate",
                        "values": '["stun:57.144.185.135:40003"]',
                    },
                    "RC_SRFLX-ip": {"statsType": "remote-candidate", "values": '["124.104.145.216"]'},
                    "RC_SRFLX-port": {"statsType": "remote-candidate", "values": "[49717]"},
                    "CP_RELAY-bytesSent": {"statsType": "candidate-pair", "values": "[180000]"},
                    "CP_RELAY-bytesReceived": {"statsType": "candidate-pair", "values": "[220000]"},
                    "CP_RELAY-nominated": {"statsType": "candidate-pair", "values": "[true]"},
                    "CP_RELAY-state": {"statsType": "candidate-pair", "values": '["succeeded"]'},
                    "CP_RELAY-localCandidateId": {"statsType": "candidate-pair", "values": '["LC_RELAY"]'},
                    "CP_RELAY-remoteCandidateId": {"statsType": "candidate-pair", "values": '["RC_RELAY"]'},
                    "LC_RELAY-candidateType": {"statsType": "local-candidate", "values": '["relay"]'},
                    "LC_RELAY-relayProtocol": {"statsType": "local-candidate", "values": '["tcp"]'},
                    "LC_RELAY-relatedPort": {"statsType": "local-candidate", "values": "[51198]"},
                    "LC_RELAY-url": {
                        "statsType": "local-candidate",
                        "values": '["turn:57.144.185.135:8080?transport=tcp"]',
                    },
                    "RC_RELAY-ip": {"statsType": "remote-candidate", "values": '["198.51.100.9"]'},
                    "RC_RELAY-port": {"statsType": "remote-candidate", "values": "[57413]"},
                },
            }
        }
    }
    gz_path: Path = tmp_path / "webrtc_internals_dump (1).gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
        json.dump(dump_payload, fh)

    matches = parse_webrtc_dump(gz_path)
    assert len(matches) == 2

    srflx = next(m for m in matches if not m.is_relay)
    assert srflx.turn_url is None
    assert srflx.remote_ip == "124.104.145.216"
    assert srflx.remote_port == 49717
    assert srflx.local_port == 43245
    assert srflx.transport_proto == "UDP"

    relay = next(m for m in matches if m.is_relay)
    assert relay.local_port is None
    assert relay.transport_proto == "TCP"
    assert relay.turn_url == "turn:57.144.185.135:8080?transport=tcp"

    local_ip: str = "192.168.1.15"
    direct_key = FlowKey("UDP", local_ip, 43245, "124.104.145.216", 49717)
    turn_key = FlowKey("TCP", local_ip, 49001, "57.144.185.135", 8080)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    signals = parse_oracle_tsv_lines(["frame.protocols\tip.src\tip.dst"], frozenset({local_ip}), plan)
    blind = BlindExtractionResult(
        flows={
            direct_key: _make_flow(direct_key, fwd_bytes=200_000, rev_bytes=250_000, duration_s=30.0),
            turn_key: _make_flow(turn_key, fwd_bytes=180_000, rev_bytes=220_000, duration_s=30.0),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    graded = grade_flows_from_signals(
        app_preset=AppPreset.MESSENGER_CALL,
        blind_result=blind,
        signals=signals,
        ice_matches=matches,
        idle_remote_ips=frozenset(),
    )
    assert graded.grades[direct_key].stratum == Stratum.PRIMARY_TARGET
    assert graded.grades[direct_key].webrtc_transport == WebrtcTransport.UDP
    assert graded.grades[turn_key].stratum == Stratum.PRIMARY_TARGET
    assert graded.grades[turn_key].webrtc_transport == WebrtcTransport.TURN_TCP_TLS


def test_turn_url_regex_extracts_bracketed_ipv6_turn_urls(tmp_path: Path) -> None:
    """Chrome rtcConfiguration fallback must harvest both IPv4 and bracketed IPv6 TURN URLs."""
    dump_payload: dict[str, object] = {
        "PeerConnections": {
            "2026-v6": {
                "rtcConfiguration": (
                    '{"iceServers":[{"urls":["turn:57.144.185.135:40003?transport=udp",'
                    '"turn:[2a03:2880:f35c:187:face:b00c:0:553e]:40003?transport=udp"]}]}'
                ),
                "stats": {
                    "CP1-bytesSent": {"statsType": "candidate-pair", "values": "[180000]"},
                    "CP1-bytesReceived": {"statsType": "candidate-pair", "values": "[220000]"},
                    "CP1-nominated": {"statsType": "candidate-pair", "values": "[true]"},
                    "CP1-state": {"statsType": "candidate-pair", "values": '["succeeded"]'},
                    "CP1-localCandidateId": {"statsType": "candidate-pair", "values": '["LC1"]'},
                    "CP1-remoteCandidateId": {"statsType": "candidate-pair", "values": '["RC1"]'},
                    "LC1-candidateType": {"statsType": "local-candidate", "values": '["relay"]'},
                    "LC1-relayProtocol": {"statsType": "local-candidate", "values": '["udp"]'},
                    "RC1-ip": {"statsType": "remote-candidate", "values": '["198.51.100.9"]'},
                    "RC1-port": {"statsType": "remote-candidate", "values": "[57413]"},
                },
            }
        }
    }
    gz_path: Path = tmp_path / "webrtc_internals_dump.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
        json.dump(dump_payload, fh)

    matches = parse_webrtc_dump(gz_path)
    assert len(matches) == 1
    assert matches[0].is_relay is True
    assert "turn:[2a03:2880:f35c:187:face:b00c:0:553e]:40003?transport=udp" in matches[0].turn_urls

    local_v6: str = "2001:4450:1234::15"
    v6_turn_key = FlowKey("UDP", local_v6, 43245, "2a03:2880:f35c:187:face:b00c:0:553e", 40003)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    signals = parse_oracle_tsv_lines(["frame.protocols\tip.src\tip.dst"], frozenset({local_v6}), plan)
    blind = BlindExtractionResult(
        flows={v6_turn_key: _make_flow(v6_turn_key, fwd_bytes=180_000, rev_bytes=220_000, duration_s=30.0)},
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    graded = grade_flows_from_signals(
        app_preset=AppPreset.MESSENGER_CALL,
        blind_result=blind,
        signals=signals,
        ice_matches=matches,
        idle_remote_ips=frozenset(),
    )
    assert graded.grades[v6_turn_key].stratum == Stratum.PRIMARY_TARGET
    assert graded.grades[v6_turn_key].webrtc_transport == WebrtcTransport.TURN_UDP


def test_webrtc_lan_p2p_shortcut_emits_specific_same_wifi_void_reason() -> None:
    """Active private-IP LAN P2P pair emits explicit Same-Wi-Fi void reason (even > 25 MB)."""
    local_ip: str = "192.168.1.15"
    lan_key = FlowKey("UDP", local_ip, 43245, "192.168.1.3", 39858)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    signals = parse_oracle_tsv_lines(["frame.protocols\tip.src\tip.dst"], frozenset({local_ip}), plan)
    lan_ice = WebrtcIceMatch(
        is_relay=False,
        remote_ip="192.168.1.3",
        remote_port=39858,
        turn_url=None,
        local_port=43245,
        transport_proto="UDP",
        bytes_sent=14_000_000,
        bytes_received=15_000_000,
    )
    blind_lan = BlindExtractionResult(
        flows={
            lan_key: _make_flow(
                lan_key,
                fwd_bytes=14_000_000,
                rev_bytes=15_000_000,  # > 25 MB total; must STILL report LAN, not congestion
                duration_s=35.0,
            )
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res_lan = grade_flows_from_signals(
        app_preset=AppPreset.MESSENGER_CALL,
        blind_result=blind_lan,
        signals=signals,
        ice_matches=[lan_ice],
        idle_remote_ips=frozenset(),
    )
    assert res_lan.stratum_counts[Stratum.PRIMARY_TARGET.value] == 0
    assert res_lan.void_reason is not None
    assert "Same-Wi-Fi / LAN P2P call detected" in res_lan.void_reason

    # Inactive LAN pair (0 bytes) must NOT trigger the Same-Wi-Fi void
    inactive_lan = WebrtcIceMatch(
        is_relay=False,
        remote_ip="192.168.1.3",
        remote_port=39858,
        turn_url=None,
        local_port=43245,
        transport_proto="UDP",
        bytes_sent=0,
        bytes_received=0,
    )
    res_inactive = grade_flows_from_signals(
        app_preset=AppPreset.MESSENGER_CALL,
        blind_result=BlindExtractionResult(
            flows={}, rejected_jumbo_flows_count=0, rejected_fragmented_flows_count=0
        ),
        signals=signals,
        ice_matches=[inactive_lan],
        idle_remote_ips=frozenset(),
    )
    assert res_inactive.void_reason is None

    # Session with a valid public WAN primary flow must NOT trigger the Same-Wi-Fi void
    wan_key = FlowKey("UDP", local_ip, 43245, "124.104.145.216", 49717)
    wan_ice = WebrtcIceMatch(
        is_relay=False,
        remote_ip="124.104.145.216",
        remote_port=49717,
        turn_url=None,
        local_port=43245,
        transport_proto="UDP",
        bytes_sent=200_000,
        bytes_received=250_000,
    )
    res_wan = grade_flows_from_signals(
        app_preset=AppPreset.MESSENGER_CALL,
        blind_result=BlindExtractionResult(
            flows={
                wan_key: _make_flow(wan_key, fwd_bytes=200_000, rev_bytes=250_000, duration_s=30.0)
            },
            rejected_jumbo_flows_count=0,
            rejected_fragmented_flows_count=0,
        ),
        signals=signals,
        ice_matches=[lan_ice, wan_ice],
        idle_remote_ips=frozenset(),
    )
    assert res_wan.stratum_counts[Stratum.PRIMARY_TARGET.value] == 1
    assert res_wan.void_reason is None


def test_ms_teams_firefox_turn_tcp_doc_level_urls_and_allocated_port(tmp_path: Path) -> None:
    """Matches real MS Teams Firefox aboutWebrtc.html where TURN URLs live outside ICE cells."""
    html_content: str = """
    <html><body>
      <div class="config">
        iceServers: ["turn:gateway-world.az.relay.teams.cloud.microsoft:3478?transport=udp",
                     "turn:gateway-world.az.relay.teams.cloud.microsoft:443?transport=tcp",
                     "turns:gateway-world.az.relay.teams.cloud.microsoft:443"]
      </div>
      <table>
        <tr>
          <th data-l10n-id="about-webrtc-ice-state">State</th>
          <th data-l10n-id="about-webrtc-nominated">Nominated</th>
          <th data-l10n-id="about-webrtc-selected">Selected</th>
          <th data-l10n-id="about-webrtc-local-candidate">Local</th>
          <th data-l10n-id="about-webrtc-remote-candidate">Remote</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-sent">Sent</th>
          <th data-l10n-id="about-webrtc-ice-pair-bytes-received">Recv</th>
        </tr>
        <tr>
          <td>succeeded</td>
          <td>true</td>
          <td>true</td>
          <td>52.114.55.35:59383/udp(relay-tcp) [non-proxied]</td>
          <td>20.202.59.10:3480/udp(relay)</td>
          <td>235704</td>
          <td>188843</td>
        </tr>
      </table>
    </body></html>
    """
    html_path: Path = tmp_path / "aboutWebrtc.html"
    html_path.write_text(html_content, encoding="utf-8")
    matches = parse_firefox_about_webrtc(html_path)
    assert len(matches) == 1
    assert matches[0].is_relay is True
    assert matches[0].local_port is None  # Must NOT treat allocated relay port 59383 as local_port!
    assert matches[0].transport_proto == "TCP"
    assert len(matches[0].turn_urls) == 2

    local_ip: str = "192.168.1.15"
    media_key = FlowKey("TCP", local_ip, 45879, "52.113.153.0", 443)
    probe_key = FlowKey("TCP", local_ip, 45880, "52.113.153.0", 443)
    plan = Http3FieldPlan(use_direct_fields=True, fields=())
    dns_lines = _tsv_header_and_row(
        {
            "ip.src": "192.168.1.1",
            "ip.dst": local_ip,
            "udp.srcport": "53",
            "udp.dstport": "44444",
            "dns.qry.name": "gateway-world.az.relay.teams.cloud.microsoft",
            "dns.a": "52.113.153.0",
        }
    )
    signals = parse_oracle_tsv_lines(dns_lines, frozenset({local_ip}), plan)
    blind = BlindExtractionResult(
        flows={
            media_key: _make_flow(
                media_key,
                fwd_packets=5000,
                rev_packets=5800,
                fwd_bytes=507_000,
                rev_bytes=396_000,
                duration_s=90.6,
            ),
            probe_key: _make_flow(
                probe_key,
                fwd_packets=60,
                rev_packets=60,
                fwd_bytes=2_000,
                rev_bytes=2_000,
                duration_s=20.0,
            ),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    res = grade_flows_from_signals(
        app_preset=AppPreset.MS_TEAMS,
        blind_result=blind,
        signals=signals,
        ice_matches=matches,
        idle_remote_ips=frozenset(),
    )
    assert res.grades[media_key].stratum == Stratum.PRIMARY_TARGET
    assert res.grades[media_key].webrtc_transport == WebrtcTransport.TURN_TCP_TLS
    assert res.grades[media_key].oracle_evidence_code == OracleEvidenceCode.RT_WEBRTC_DUMP_TURN_TCP_TLS
    assert res.grades[probe_key].stratum != Stratum.PRIMARY_TARGET


def test_youtube_ad_netflix_onedrive_direction_bulk_floors_and_empty_keylog(tmp_path: Path) -> None:
    local_ip: str = "192.168.1.50"
    plan = Http3FieldPlan(use_direct_fields=True, fields=())

    # 1. YouTube: short < 15s pre-roll ad rejected; long /videoplayback passes; /generate_204 rejected
    yt_short = FlowKey("UDP", local_ip, 60001, "142.250.199.10", 443)
    yt_long = FlowKey("UDP", local_ip, 60002, "142.250.199.11", 443)
    yt_204 = FlowKey("UDP", local_ip, 60003, "142.250.199.12", 443)
    hdr = _tsv_header_and_row({})[0]
    yt_lines = [
        hdr,
        _tsv_header_and_row(
            {
                "ip.src": local_ip,
                "ip.dst": "142.250.199.10",
                "udp.srcport": "60001",
                "udp.dstport": "443",
                "http3.headers.authority": "rr1.googlevideo.com",
                "http3.headers.path": "/videoplayback?id=ad",
            }
        )[1],
        _tsv_header_and_row(
            {
                "ip.src": local_ip,
                "ip.dst": "142.250.199.11",
                "udp.srcport": "60002",
                "udp.dstport": "443",
                "http3.headers.authority": "rr2.googlevideo.com",
                "http3.headers.path": "/videoplayback?id=main",
            }
        )[1],
        _tsv_header_and_row(
            {
                "ip.src": local_ip,
                "ip.dst": "142.250.199.12",
                "udp.srcport": "60003",
                "udp.dstport": "443",
                "http3.headers.authority": "www.youtube.com",
                "http3.headers.path": "/generate_204",
            }
        )[1],
    ]
    yt_sig = parse_oracle_tsv_lines(yt_lines, frozenset({local_ip}), plan)
    yt_blind = BlindExtractionResult(
        flows={
            yt_short: _make_flow(yt_short, fwd_bytes=10_000, rev_bytes=1_000_000, duration_s=5.0),
            yt_long: _make_flow(yt_long, fwd_bytes=10_000, rev_bytes=1_000_000, duration_s=30.0),
            yt_204: _make_flow(yt_204, fwd_bytes=10_000, rev_bytes=1_000_000, duration_s=30.0),
        },
        rejected_jumbo_flows_count=0,
        rejected_fragmented_flows_count=0,
    )
    yt_res = grade_flows_from_signals(
        app_preset=AppPreset.YOUTUBE,
        blind_result=yt_blind,
        signals=yt_sig,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert yt_res.grades[yt_short].stratum != Stratum.PRIMARY_TARGET
    assert yt_res.grades[yt_long].stratum == Stratum.PRIMARY_TARGET
    assert yt_res.grades[yt_204].stratum != Stratum.PRIMARY_TARGET

    # 2. Netflix: *.nflxvideo.net passes; image/* poster rejected
    nf_ok = FlowKey("TCP", local_ip, 60010, "45.57.10.10", 443)
    nf_img = FlowKey("TCP", local_ip, 60011, "45.57.10.11", 443)
    nf_sig = parse_oracle_tsv_lines(
        [
            hdr,
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "45.57.10.10",
                    "tcp.srcport": "60010",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "ipv4-c001.nflxvideo.net",
                    "http2.headers.path": "/range/0-100000",
                }
            )[1],
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "45.57.10.11",
                    "tcp.srcport": "60011",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "ipv4-c001.nflxvideo.net",
                    "http2.headers.content_type": "image/webp",
                }
            )[1],
        ],
        frozenset({local_ip}),
        plan,
    )
    nf_res = grade_flows_from_signals(
        app_preset=AppPreset.NETFLIX,
        blind_result=BlindExtractionResult(
            flows={
                nf_ok: _make_flow(nf_ok, fwd_bytes=10_000, rev_bytes=2_000_000),
                nf_img: _make_flow(nf_img, fwd_bytes=10_000, rev_bytes=500_000),
            },
            rejected_jumbo_flows_count=0,
            rejected_fragmented_flows_count=0,
        ),
        signals=nf_sig,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert nf_res.grades[nf_ok].stratum == Stratum.PRIMARY_TARGET
    assert nf_res.grades[nf_ok].oracle_evidence_code == OracleEvidenceCode.MM_NETFLIX_CDN_MEDIA
    assert nf_res.grades[nf_img].stratum != Stratum.PRIMARY_TARGET

    # 3. OneDrive / MS Teams: /items/<id>/content download vs upload direction + bulk floors
    od_dl = FlowKey("TCP", local_ip, 60020, "13.107.42.14", 443)
    od_up_oct = FlowKey("TCP", local_ip, 60021, "13.107.42.15", 443)
    od_bal = FlowKey("TCP", local_ip, 60022, "13.107.42.16", 443)
    od_small = FlowKey("TCP", local_ip, 60023, "13.107.42.17", 443)
    od_sig = parse_oracle_tsv_lines(
        [
            hdr,
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "13.107.42.14",
                    "tcp.srcport": "60020",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "contoso.sharepoint.com",
                    "http2.headers.method": "GET",
                    "http2.headers.path": "/_api/v2.0/drives/1/items/abc/content",
                }
            )[1],
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "13.107.42.15",
                    "tcp.srcport": "60021",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "my.microsoftpersonalcontent.com",
                    "http2.headers.method": "POST",
                    "http2.headers.content_type": "application/octet-stream",
                }
            )[1],
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "13.107.42.16",
                    "tcp.srcport": "60022",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "contoso.sharepoint.com",
                    "http2.headers.content_type": "application/octet-stream",
                }
            )[1],
            _tsv_header_and_row(
                {
                    "ip.src": local_ip,
                    "ip.dst": "13.107.42.17",
                    "tcp.srcport": "60023",
                    "tcp.dstport": "443",
                    "http2.headers.authority": "contoso.sharepoint.com",
                    "http2.headers.content_type": "application/octet-stream",
                }
            )[1],
        ],
        frozenset({local_ip}),
        plan,
    )
    od_res = grade_flows_from_signals(
        app_preset=AppPreset.MS_TEAMS_FILES,
        blind_result=BlindExtractionResult(
            flows={
                od_dl: _make_flow(od_dl, fwd_bytes=10_000, rev_bytes=5_000_000),
                od_up_oct: _make_flow(od_up_oct, fwd_bytes=5_000_000, rev_bytes=20_000),
                od_bal: _make_flow(od_bal, fwd_bytes=500_000, rev_bytes=500_000),  # 0.5 < 0.85 dominance
                od_small: _make_flow(od_small, fwd_bytes=1_000, rev_bytes=200_000),  # < 512 KB
            },
            rejected_jumbo_flows_count=0,
            rejected_fragmented_flows_count=0,
        ),
        signals=od_sig,
        ice_matches=[],
        idle_remote_ips=frozenset(),
    )
    assert od_res.grades[od_dl].stratum == Stratum.PRIMARY_TARGET
    assert od_res.grades[od_dl].oracle_evidence_code == OracleEvidenceCode.BULK_CONTENT_DISPOSITION_ATTACHMENT
    assert od_res.grades[od_up_oct].stratum == Stratum.PRIMARY_TARGET
    assert od_res.grades[od_up_oct].oracle_evidence_code == OracleEvidenceCode.BULK_ONEDRIVE_UPLOAD_SESSION
    assert od_res.grades[od_bal].stratum != Stratum.PRIMARY_TARGET
    assert od_res.grades[od_small].stratum != Stratum.PRIMARY_TARGET

    # 4. 0-byte sslkeys.log voids SSLKEYLOG_REQUIRED_PRESETS cleanly
    empty_keys = tmp_path / "sslkeys.log"
    empty_keys.write_bytes(b"")
    voided = run_oracle_grading(
        pcap_path=tmp_path / "none.pcap",
        sslkeylog_path=empty_keys,
        webrtc_html_path=None,
        app_preset=AppPreset.YOUTUBE,
        blind_result=yt_blind,
        idle_remote_ips=frozenset(),
        tshark_bin=Path("/usr/bin/tshark"),
    )
    assert voided.void_reason is not None and "sslkeys.log" in voided.void_reason


def test_run_rfc7983_crosscheck_on_real_synthetic_pcap(tmp_path: Path) -> None:
    tshark_bin_str: str | None = shutil.which("tshark")
    assert tshark_bin_str is not None
    pcap_path: Path = tmp_path / "rfc7983.pcap"
    local_ip: str = "192.168.1.50"
    srtp_key = FlowKey("UDP", local_ip, 57001, "74.125.250.10", 19305)
    other_key = FlowKey("UDP", local_ip, 57002, "74.125.250.11", 19306)
    wrpcap(
        str(pcap_path),
        [
            IP(src=local_ip, dst="74.125.250.10") / UDP(sport=57001, dport=19305) / Raw(b"\x80\x6f" + b"\x11" * 60),
            IP(src=local_ip, dst="74.125.250.11") / UDP(sport=57002, dport=19306) / Raw(b"\x45\x00" + b"\x22" * 60),
        ],
    )
    checked = run_rfc7983_crosscheck(pcap_path, [srtp_key, other_key], Path(tshark_bin_str))
    assert checked[srtp_key] is True
    assert checked[other_key] is False
