# `ppqos-traffic-collector`

> **Contributors:** Follow the step-by-step **[Contributor Traffic Capture Guide](docs/guides/contributor-capture-guide.md)** to set up, capture, check progress, upload to Google Drive, and safely clean up your laptop.

A standalone, **research-first, contributor-side** traffic collection prototype for **Linux** and **Windows** (isolated **Firefox** for 9 apps + isolated **Chrome/Chromium** for Messenger Call) across our thesis group's **6 machines (`3` Linux + `3` Windows)**.

### Purpose (Prototype-First)

This repository prototypes harvesting a clean, multi-network, zero-PII **2026 QoS traffic dataset** (`1,260` balanced `1 : 1 : 1` flows across `Real-Time-Interactive`, `Multimedia-Streaming`, and `Bulk-Transfer` — `70 / 70 / 70` per machine). It follows our best current networking and ML research—**not** legacy constraints of our older gateway/controller code. If models trained on this 2026 dataset prove strong on unseen live traffic, we will migrate the thesis pipeline and gateway to this methodology; otherwise, our existing `ISCXVPN2016` baseline remains untouched.

---

## Core Design Guarantees

- **100% Local Processing & Zero PII Uploaded:** Raw captures (`traffic.pcap`), TLS session keys (`sslkeys.log`), and `about:webrtc` dumps **never leave your computer** and are automatically deleted right after export. Only verified, already-labeled numeric packet-sequence tables (first **100** wire packets per flow) are saved into `exports/<contributor_alias>/`.
- **Re-Executable, Atomic Capture Runs + `ppqos-status`:** Finish one short capture run, pause for an hour or a day, and resume later. Interrupting mid-run voids **only** that one interrupted run (never earlier saved runs) and writes nothing into `exports/`.
- **Reversible Setup & Cleanup:** Every tool installed by our setup script (including Windows `Wireshark` and `Npcap` separately) is recorded in `install_manifest.json`. Running `cleanup` uninstalls **only** what our collector added—never touching preexisting software.
- **Strict Wire-Quality Guardrails:** Blocks active VPNs and verifies that **both TCP and UDP NIC offloading** (Windows `LSO`/`RSC`/`USO`/`URO`; Linux `TSO`/`GSO`/`GRO`/`LRO`) are OFF before recording a single packet.
- **Strictly Contributor-Side:** Contributors drag-and-drop `exports/<contributor_alias>/` into a shared Google Drive folder. All dataset merging and model training happen later in a separate repository (`thesis-traffic-classification-pipeline`).

---

## End-to-End Contributor Workflow

```mermaid
flowchart TD
    A["1. Reversible Setup (setup.ps1 / setup.sh + DRM Init)"] -->|"Writes install_manifest.json"| B["2. Pre-Flight Checks (No VPN, All TCP+UDP Offloads OFF, tshark >= 4.2)"]
    B -->|"If any offload stays ON"| X["Stop & Open docs/guides/troubleshooting-nic-offloading.md"]
    B -->|"All checks pass"| C["3. Isolated Firefox Profile (about:blank 15s warmup, then capture)"]
    C -->|"Linux tcpdump -Z / Windows dumpcap.exe"| D["Local Staging (traffic.pcap + sslkeys.log + about:webrtc HTML)"]
    D -->|"Mid-run abort / missing dump"| V["SESSION VOIDED (Wipe staging, restore offloads, write nothing)"]
    D -->|"Clean finish"| E["4. Blind 100-Packet Extractor (tshark desegmentation OFF, l4_payload_len + E2 flags)"]
    D -->|"Clean finish"| F["5. Offline Oracle v2 (Decrypted HTTP2/3 + Zoom wss + about:webrtc UDP & TURN-TCP/TLS)"]
    E --> G["6. Join, Per-Flow MTU Check (ip_len <= 1500 B) & Congestion Check"]
    F --> G
    G --> H["7. Anonymizer, Allowlist-First PII Scanner & SHA-256 Checksums"]
    H -->|"Atomic move + SESSION SAVED"| I["exports/<alias>/<QoS-Class>/*_packets100.parquet -> ppqos-status -> Google Drive"]
    H -->|"Auto-delete raw files"| J["Raw PCAP, sslkeys.log & about:webrtc Deleted Locally"]
    I --> K["8. Reversible Cleanup (cleanup.ps1 / cleanup.sh)"]
```

---

## Contributor Guides (`docs/guides/`)

| Document                                                                                         | What It Covers                                                                                                                                                                              |
| :----------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`docs/guides/contributor-capture-guide.md`](docs/guides/contributor-capture-guide.md)           | Step-by-step manual for groupmates on Windows and Linux: exact commands for setup, `ppqos-status`, capturing each app, uploading to Google Drive, and safe cleanup.                         |
| [`docs/guides/troubleshooting-nic-offloading.md`](docs/guides/troubleshooting-nic-offloading.md) | Plain-English contributor guide for disabling Windows `LSO`/`RSC`/`USO`/`URO` (PowerShell + Device Manager) and Linux `TSO`/`GSO`/`GRO`/`LRO` (`ethtool`) when the pre-capture check stops. |
