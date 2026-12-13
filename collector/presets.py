"""App presets, curated non-.exe Bulk & YouTube catalogs, and download/WebRTC watchers."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from collector.schemas import AppPreset, QosClass

logger: Final[logging.Logger] = logging.getLogger(__name__)

MIN_DOWNLOAD_COMPLETION_BYTES: Final[int] = 5 * 1024 * 1024

# Permanent, non-.exe 7-31 MB (<= 35 MB cap) fast non-Fastly archives mixing HTTP/3 QUIC & HTTP/2 TCP CDNs
PUBLIC_DOWNLOAD_URLS: Final[tuple[str, ...]] = (
    "https://dl.google.com/android/repository/platform-tools_r35.0.2-linux.zip",
    "https://releases.hashicorp.com/terraform/1.9.8/terraform_1.9.8_linux_amd64.zip",
    "https://nodejs.org/dist/v20.18.1/node-v20.18.1-linux-x64.tar.xz",
    "https://github.com/git/git/archive/refs/tags/v2.47.0.tar.gz",
    "https://get.helm.sh/helm-v3.16.3-linux-amd64.tar.gz",
    "https://github.com/jgm/pandoc/releases/download/3.5/pandoc-3.5-linux-amd64.tar.gz",
    "https://dl.google.com/android/repository/platform-tools_r35.0.1-linux.zip",
    "https://ftp.gnu.org/gnu/glibc/glibc-2.40.tar.xz",
    "https://nodejs.org/dist/v22.11.0/node-v22.11.0-linux-x64.tar.xz",
    "https://github.com/python/cpython/archive/refs/tags/v3.12.7.tar.gz",
)

# Permanent public 1080p Creative Commons / Blender Foundation / open educational videos
YOUTUBE_CURATED_URLS: Final[tuple[str, ...]] = (
    "https://www.youtube.com/watch?v=aqz-KE-bpKQ",  # Big Buck Bunny 60fps
    "https://www.youtube.com/watch?v=eRsGyueVLvQ",  # Sintel (Blender Open Movie)
    "https://www.youtube.com/watch?v=R6MlUcmOul8",  # Tears of Steel (Blender)
    "https://www.youtube.com/watch?v=UXqq0ZvbOnk",  # Cosmos Laundromat
    "https://www.youtube.com/watch?v=WhWc3b3KhnY",  # Spring (Blender Open Movie)
    "https://www.youtube.com/watch?v=_cMxraX_5RE",  # Charge (Blender Open Movie)
    "https://www.youtube.com/watch?v=YE7VzlLtp-4",  # Big Buck Bunny Official
    "https://www.youtube.com/watch?v=mN0zPOpADL4",  # Agent 327 (Blender)
    "https://www.youtube.com/watch?v=SkVqJ1SGeL0",  # Caminandes 3: Llamigos
)


@dataclass(frozen=True)
class PresetSpec:
    """Operational workflow specification for a single collector app preset."""

    preset: AppPreset
    qos_class: QosClass
    display_name: str
    entry_url: str
    requires_webrtc_dump: bool
    requires_sslkeylog: bool
    prompts_call_mode: bool
    is_automated_batch: bool
    default_urls_per_run: int
    default_per_url_duration_s: int
    checklist: tuple[str, ...]
    browser: Literal["firefox", "chrome"] = "firefox"
    extra_entry_urls: tuple[str, ...] = ()


PRESET_SPECS: Final[dict[AppPreset, PresetSpec]] = {
    AppPreset.GOOGLE_MEET: PresetSpec(
        preset=AppPreset.GOOGLE_MEET,
        qos_class=QosClass.REAL_TIME,
        display_name="Google Meet (WebRTC)",
        entry_url="https://meet.google.com/",
        requires_webrtc_dump=True,
        requires_sslkeylog=False,
        prompts_call_mode=True,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=35,
        checklist=(
            "Pair with a groupmate OR 2nd phone on 4G/5G mobile data (Wi-Fi OFF on phone).",
            "NEVER mute the microphone on either end! Mute speaker volume or use earphones.",
            "Stay in the active call for >= 25 seconds.",
            "BEFORE hanging up: open a new tab -> about:webrtc -> Save Page into the staging folder.",
        ),
    ),
    AppPreset.MESSENGER_CALL: PresetSpec(
        preset=AppPreset.MESSENGER_CALL,
        qos_class=QosClass.REAL_TIME,
        display_name="Messenger Call (Chrome WebRTC)",
        entry_url="https://www.facebook.com/messages",
        requires_webrtc_dump=True,
        requires_sslkeylog=False,
        prompts_call_mode=True,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=35,
        checklist=(
            "Isolated Chrome/Chromium opens TWO tabs: chrome://webrtc-internals + Facebook Messages.",
            "Keep the chrome://webrtc-internals tab open BEFORE placing the call!",
            "Call a groupmate OR 2nd phone on 4G/5G mobile data (Wi-Fi OFF on phone); NEVER mute mic.",
            "Stay connected >= 25s. BEFORE hanging up: switch to chrome://webrtc-internals -> "
            "Create a WebRTC-Internals dump -> Download the 'webrtc-internals dump' file.",
        ),
        browser="chrome",
        extra_entry_urls=("chrome://webrtc-internals",),
    ),
    AppPreset.MS_TEAMS: PresetSpec(
        preset=AppPreset.MS_TEAMS,
        qos_class=QosClass.REAL_TIME,
        display_name="MS Teams Web (WebRTC)",
        entry_url="https://teams.microsoft.com/",
        requires_webrtc_dump=True,
        requires_sslkeylog=False,
        prompts_call_mode=True,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=35,
        checklist=(
            "Join a call with a groupmate OR 2nd phone on 4G/5G mobile data (Wi-Fi OFF).",
            "NEVER mute the microphone! Keep active for >= 25 seconds.",
            "BEFORE hanging up: open a new tab -> about:webrtc -> Save Page into the staging folder.",
        ),
    ),
    AppPreset.ZOOM_WEB: PresetSpec(
        preset=AppPreset.ZOOM_WEB,
        qos_class=QosClass.REAL_TIME,
        display_name="Zoom Web (wss:// TCP/TLS)",
        entry_url="https://app.zoom.us/wc",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=True,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=35,
        checklist=(
            "Join a Zoom meeting via browser (Join from Your Browser, NOT desktop client).",
            "Pair with a groupmate OR 2nd phone on 4G/5G mobile data; NEVER mute the mic.",
            "Keep the call active for >= 25 seconds (no about:webrtc dump needed for Zoom Web).",
        ),
    ),
    AppPreset.DISCORD_WEB: PresetSpec(
        preset=AppPreset.DISCORD_WEB,
        qos_class=QosClass.REAL_TIME,
        display_name="Discord Web (WebRTC)",
        entry_url="https://discord.com/app",
        requires_webrtc_dump=True,
        requires_sslkeylog=False,
        prompts_call_mode=True,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=35,
        checklist=(
            "Join a Discord voice/video call with a groupmate or 2nd phone on 4G/5G mobile data.",
            "NEVER mute the microphone! Keep active for >= 25 seconds.",
            "BEFORE hanging up: open a new tab -> about:webrtc -> Save Page into the staging folder.",
        ),
    ),
    AppPreset.YOUTUBE: PresetSpec(
        preset=AppPreset.YOUTUBE,
        qos_class=QosClass.MULTIMEDIA,
        display_name="YouTube (Automated 1080p Batch)",
        entry_url="https://www.youtube.com/",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=True,
        default_urls_per_run=2,
        default_per_url_duration_s=50,
        checklist=(
            "Automated batch: opens 2 curated public videos (~50s each) inside collector Firefox.",
            "Leave collector Firefox playing uninterrupted until the batch finishes.",
        ),
    ),
    AppPreset.NETFLIX: PresetSpec(
        preset=AppPreset.NETFLIX,
        qos_class=QosClass.MULTIMEDIA,
        display_name="Netflix Web (Widevine DRM)",
        entry_url="https://www.netflix.com/browse",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=55,
        checklist=(
            "Play 1-2 distinct titles for 45-60 seconds each (Widevine DRM enabled).",
            "Press Enter in the terminal when playback finishes.",
        ),
    ),
    AppPreset.SPOTIFY: PresetSpec(
        preset=AppPreset.SPOTIFY,
        qos_class=QosClass.MULTIMEDIA,
        display_name="Spotify Web (Widevine Audio)",
        entry_url="https://open.spotify.com/",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=55,
        checklist=(
            "Play 2-3 distinct tracks for 45-60 seconds each in Spotify Web.",
            "Press Enter in the terminal when finished.",
        ),
    ),
    AppPreset.PUBLIC_DOWNLOADS: PresetSpec(
        preset=AppPreset.PUBLIC_DOWNLOADS,
        qos_class=QosClass.BULK,
        display_name="Public Browser Downloads (Automated Batch)",
        entry_url=PUBLIC_DOWNLOAD_URLS[0],
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=True,
        default_urls_per_run=2,
        default_per_url_duration_s=120,
        checklist=(
            "Automated batch: downloads 2 curated non-.exe files (7-31 MB, <= 35 MB cap) into downloads_tmp/.",
            "Waits until each download completes (>= 5 MB, no .part file), then auto-deletes.",
        ),
    ),
    AppPreset.GOOGLE_DRIVE: PresetSpec(
        preset=AppPreset.GOOGLE_DRIVE,
        qos_class=QosClass.BULK,
        display_name="Google Drive (Downloads & Uploads)",
        entry_url="https://drive.google.com/",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=60,
        checklist=(
            "Download OR upload 1-2 files (>= 10 MB each); balance 10 downloads + 10 uploads total.",
            "Wait until transfer completes, then press Enter in the terminal.",
        ),
    ),
    AppPreset.MS_TEAMS_FILES: PresetSpec(
        preset=AppPreset.MS_TEAMS_FILES,
        qos_class=QosClass.BULK,
        display_name="MS Teams / OneDrive Files (Downloads & Uploads)",
        entry_url="https://onedrive.live.com/",
        requires_webrtc_dump=False,
        requires_sslkeylog=True,
        prompts_call_mode=False,
        is_automated_batch=False,
        default_urls_per_run=1,
        default_per_url_duration_s=60,
        checklist=(
            "Download OR upload 1-2 files (>= 10 MB each) via OneDrive or MS Teams Files.",
            "Balance 10 downloads + 10 uploads total, then press Enter when complete.",
        ),
    ),
}


def get_active_presets(*, has_netflix: bool = True) -> list[PresetSpec]:
    """Return the ordered list of active capture presets for the interactive menu."""
    order: list[AppPreset] = [
        AppPreset.GOOGLE_MEET,
        AppPreset.MS_TEAMS,
        AppPreset.ZOOM_WEB,
        AppPreset.DISCORD_WEB,
        AppPreset.MESSENGER_CALL,
        AppPreset.YOUTUBE,
    ]
    if has_netflix:
        order.append(AppPreset.NETFLIX)
    order.extend(
        [
            AppPreset.SPOTIFY,
            AppPreset.PUBLIC_DOWNLOADS,
            AppPreset.GOOGLE_DRIVE,
            AppPreset.MS_TEAMS_FILES,
        ]
    )
    return [PRESET_SPECS[p] for p in order]


def select_batch_urls(preset: AppPreset, session_offset: int, count: int = 2) -> list[str]:
    """Select ``count`` curated URLs rotating deterministically by ``session_offset``."""
    catalog: tuple[str, ...]
    if preset == AppPreset.YOUTUBE:
        catalog = YOUTUBE_CURATED_URLS
    elif preset == AppPreset.PUBLIC_DOWNLOADS:
        catalog = PUBLIC_DOWNLOAD_URLS
    else:
        return [PRESET_SPECS[preset].entry_url]

    start: int = (session_offset * count) % len(catalog)
    return [catalog[(start + i) % len(catalog)] for i in range(min(count, len(catalog)))]


def wait_for_download_completion(
    downloads_dir: Path,
    before_files: set[str],
    *,
    min_bytes: int = MIN_DOWNLOAD_COMPLETION_BYTES,
    timeout_s: float = 180.0,
    poll_s: float = 1.0,
) -> Path | None:
    """Watch downloads_tmp/ until a newly created file finishes (>= min_bytes, no .part file)."""
    deadline: float = time.monotonic() + timeout_s
    stable_sizes: dict[str, int] = {}

    while time.monotonic() < deadline:
        if downloads_dir.is_dir():
            current_entries: list[Path] = list(downloads_dir.iterdir())
            part_names: set[str] = {p.name for p in current_entries if p.name.endswith(".part")}
            for entry in current_entries:
                if not entry.is_file():
                    continue
                if entry.name in before_files or entry.name.endswith(".part"):
                    continue
                if f"{entry.name}.part" in part_names:
                    continue
                try:
                    size: int = entry.stat().st_size
                except OSError:
                    continue
                if size < min_bytes:
                    continue
                if stable_sizes.get(entry.name) == size:
                    return entry
                stable_sizes[entry.name] = size
        time.sleep(poll_s)
    return None


def find_webrtc_dump(
    staging_dir: Path,
    downloads_dir: Path | None = None,
    *,
    browser: str = "firefox",
    min_mtime: float | None = None,
) -> Path | None:
    """Discover a non-empty WebRTC dump (Firefox about:webrtc HTML or Chrome internals JSON/gzip)."""
    search_dirs: list[Path] = [staging_dir]
    if browser == "chrome" and downloads_dir is not None:
        search_dirs.append(downloads_dir)

    allowed_exts: tuple[str, ...] = (
        (".gz", ".txt", ".json") if browser == "chrome" else (".html", ".htm")
    )
    candidates: list[tuple[float, Path]] = []
    for folder in search_dirs:
        if not folder.is_dir():
            continue
        for entry in folder.iterdir():
            lowered: str = entry.name.lower()
            if (
                not entry.is_file()
                or "webrtc" not in lowered
                or not lowered.endswith(allowed_exts)
                or lowered.endswith(".crdownload")
            ):
                continue
            try:
                stat_res = entry.stat()
            except OSError:
                continue
            if stat_res.st_size <= 0:
                continue
            if min_mtime is not None and stat_res.st_mtime < min_mtime:
                continue
            candidates.append((stat_res.st_mtime, entry))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]
