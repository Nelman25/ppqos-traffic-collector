"""State-receipt manifest I/O and validation for safe reversible cleanup."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import re
import socket
import tempfile
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from collector.schemas import (
    MANIFEST_SCHEMA_VERSION,
    ComponentRecord,
    ContributorProfile,
    InstallManifest,
    LinkType,
    NicOffloadSnapshot,
    OsName,
)

logger: Final[logging.Logger] = logging.getLogger(__name__)

DEFAULT_HOME_DIR: Final[Path] = Path.home() / ".ppqos_collector"
DEFAULT_MANIFEST_PATH: Final[Path] = DEFAULT_HOME_DIR / "install_manifest.json"

CONTRIBUTOR_ALIAS_RE: Final[re.Pattern[str]] = re.compile(r"^contrib_\d{2,3}$")
SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9_]{2,32}$")


class ManifestError(RuntimeError):
    """Raised when install_manifest.json is missing, unreadable, or invalid."""


def _current_os_username() -> str:
    """Return the local OS username safely even in headless shells without a tty."""
    try:
        return os.getlogin()
    except OSError:
        return getpass.getuser()


def validate_contributor_alias(alias: str) -> str:
    """Validate contributor alias against ``^contrib_\\d{2,3}$`` and local identity checks."""
    cleaned: str = alias.strip()
    if not CONTRIBUTOR_ALIAS_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid contributor_alias {alias!r}: must match ^contrib_\\d{{2,3}}$ (e.g., contrib_04)."
        )

    username: str = _current_os_username().strip().lower()
    hostname: str = socket.gethostname().strip().lower()
    if cleaned.lower() in {username, hostname}:
        raise ValueError(
            f"contributor_alias {cleaned!r} must not match local OS username or hostname."
        )
    return cleaned


def validate_slug(value: str, field_name: str) -> str:
    """Validate a controlled lowercase identifier slug (2-32 chars)."""
    cleaned: str = value.strip()
    if not SLUG_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid {field_name} {value!r}: must match ^[a-z0-9_]{{2,32}}$."
        )
    return cleaned


def _parse_component(name: str, raw: dict[str, Any]) -> ComponentRecord:
    """Parse a single component record from JSON."""
    if not isinstance(raw.get("preexisting"), bool) or not isinstance(
        raw.get("installed_by_collector"), bool
    ):
        raise ManifestError(f"Component {name!r} missing boolean preexisting/installed flags.")

    return ComponentRecord(
        name=name,
        preexisting=raw["preexisting"],
        installed_by_collector=raw["installed_by_collector"],
        installer=raw.get("installer"),
        package_id=raw.get("package_id"),
        path=raw.get("path"),
        uninstaller_path=raw.get("uninstaller_path"),
    )


def _parse_profile(raw: dict[str, Any]) -> ContributorProfile:
    """Parse and validate contributor_profile section."""
    alias: str = validate_contributor_alias(str(raw["contributor_alias"]))
    isp_tag: str = validate_slug(str(raw["isp_tag"]), "isp_tag")
    net_tag: str = validate_slug(str(raw["network_group_tag"]), "network_group_tag")
    browser: str = str(raw.get("browser", "firefox")).strip().lower()
    if browser != "firefox":
        raise ManifestError(f"Unsupported browser {browser!r}; prototype requires 'firefox'.")
    link_type = LinkType(str(raw["link_type"]).strip().lower())
    has_netflix_raw: Any = raw.get("has_netflix", True)
    if not isinstance(has_netflix_raw, bool):
        raise ManifestError("contributor_profile.has_netflix must be a boolean.")
    chrome_raw: Any = raw.get("chrome_binary")
    chrome_binary: str | None = str(chrome_raw) if chrome_raw else None

    return ContributorProfile(
        contributor_alias=alias,
        browser=browser,
        browser_binary=str(raw["browser_binary"]),
        isp_tag=isp_tag,
        network_group_tag=net_tag,
        link_type=link_type,
        has_netflix=has_netflix_raw,
        chrome_binary=chrome_binary,
    )


def _parse_nic_offloads(raw: dict[str, Any]) -> NicOffloadSnapshot:
    """Parse nic_offloads_original section."""
    adapter_name: str = str(raw["adapter_name"])
    interface_guid: str | None = (
        str(raw["interface_guid"]) if raw.get("interface_guid") is not None else None
    )
    flags: dict[str, str] = {
        str(k): str(v)
        for k, v in raw.items()
        if k not in {"adapter_name", "interface_guid"}
    }
    return NicOffloadSnapshot(
        adapter_name=adapter_name,
        flags=flags,
        interface_guid=interface_guid,
    )


def load_manifest(path: Path = DEFAULT_MANIFEST_PATH) -> InstallManifest:
    """Load and validate ~/.ppqos_collector/install_manifest.json."""
    if not path.is_file():
        raise ManifestError(f"Manifest not found at {path}")
    try:
        raw_data: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Failed to read manifest at {path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ManifestError(f"Manifest at {path} must be a JSON object.")

    schema_version: Any = raw_data.get("schema_version")
    if schema_version != MANIFEST_SCHEMA_VERSION:
        raise ManifestError(
            f"Unsupported manifest schema_version={schema_version!r} (expected {MANIFEST_SCHEMA_VERSION})."
        )

    try:
        os_name = OsName(str(raw_data["os"]).strip().lower())
        created_utc: str = str(raw_data["created_utc"])
        profile: ContributorProfile = _parse_profile(raw_data["contributor_profile"])
        raw_components: Any = raw_data["components"]
        if not isinstance(raw_components, dict):
            raise ManifestError("Manifest 'components' must be an object.")
        components: dict[str, ComponentRecord] = {
            str(k): _parse_component(str(k), v) for k, v in raw_components.items()
        }
        nic_offloads: NicOffloadSnapshot = _parse_nic_offloads(raw_data["nic_offloads_original"])
        drm_initialized: bool = bool(raw_data.get("drm_initialized", False))
    except (KeyError, TypeError, ValueError) as exc:
        raise ManifestError(f"Invalid manifest schema at {path}: {exc}") from exc

    return InstallManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        os=os_name,
        created_utc=created_utc,
        contributor_profile=profile,
        components=components,
        nic_offloads_original=nic_offloads,
        drm_initialized=drm_initialized,
    )


def manifest_to_dict(manifest: InstallManifest) -> dict[str, Any]:
    """Serialize InstallManifest into the canonical Spec 01 §2 JSON shape."""
    components_dict: dict[str, dict[str, Any]] = {}
    for name, rec in manifest.components.items():
        entry: dict[str, Any] = {
            "preexisting": rec.preexisting,
            "installed_by_collector": rec.installed_by_collector,
        }
        if rec.installer is not None:
            entry["installer"] = rec.installer
        if rec.package_id is not None:
            entry["package_id"] = rec.package_id
        if rec.path is not None:
            entry["path"] = rec.path
        if rec.uninstaller_path is not None:
            entry["uninstaller_path"] = rec.uninstaller_path
        components_dict[name] = entry

    nic_dict: dict[str, Any] = {"adapter_name": manifest.nic_offloads_original.adapter_name}
    if manifest.nic_offloads_original.interface_guid is not None:
        nic_dict["interface_guid"] = manifest.nic_offloads_original.interface_guid
    nic_dict.update(manifest.nic_offloads_original.flags)

    profile: ContributorProfile = manifest.contributor_profile
    profile_dict: dict[str, Any] = {
        "contributor_alias": profile.contributor_alias,
        "browser": profile.browser,
        "browser_binary": profile.browser_binary,
        "isp_tag": profile.isp_tag,
        "network_group_tag": profile.network_group_tag,
        "link_type": profile.link_type.value,
        "has_netflix": profile.has_netflix,
    }
    if profile.chrome_binary is not None:
        profile_dict["chrome_binary"] = profile.chrome_binary

    return {
        "schema_version": manifest.schema_version,
        "os": manifest.os.value,
        "created_utc": manifest.created_utc,
        "contributor_profile": profile_dict,
        "components": components_dict,
        "nic_offloads_original": nic_dict,
        "drm_initialized": manifest.drm_initialized,
    }


def save_manifest_atomic(
    manifest: InstallManifest,
    path: Path = DEFAULT_MANIFEST_PATH,
) -> None:
    """Write install_manifest.json atomically via temp file + os.replace."""
    validate_contributor_alias(manifest.contributor_profile.contributor_alias)
    validate_slug(manifest.contributor_profile.isp_tag, "isp_tag")
    validate_slug(manifest.contributor_profile.network_group_tag, "network_group_tag")

    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)

    payload: str = json.dumps(manifest_to_dict(manifest), indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    logger.info("Saved install manifest atomically to %s", path)


def merge_manifest_idempotent(
    existing: InstallManifest | None,
    updated: InstallManifest,
) -> InstallManifest:
    """Preserve Run-1 preexisting/installed_by_collector flags across repeated setup runs."""
    if existing is None:
        return updated

    merged_components: dict[str, ComponentRecord] = dict(existing.components)
    for name, new_rec in updated.components.items():
        old_rec: ComponentRecord | None = existing.components.get(name)
        if old_rec is None:
            merged_components[name] = new_rec
            continue
        merged_components[name] = ComponentRecord(
            name=name,
            preexisting=old_rec.preexisting,
            installed_by_collector=old_rec.installed_by_collector,
            installer=new_rec.installer or old_rec.installer,
            package_id=new_rec.package_id or old_rec.package_id,
            path=new_rec.path or old_rec.path,
            uninstaller_path=new_rec.uninstaller_path or old_rec.uninstaller_path,
        )

    return InstallManifest(
        schema_version=existing.schema_version,
        os=existing.os,
        created_utc=existing.created_utc,
        contributor_profile=updated.contributor_profile,
        components=merged_components,
        nic_offloads_original=existing.nic_offloads_original,
        drm_initialized=existing.drm_initialized or updated.drm_initialized,
    )


def components_to_uninstall(manifest: InstallManifest | None) -> list[ComponentRecord]:
    """Return strictly components installed by collector and not preexisting.

    If manifest is None (missing/unreadable), refuses to return any component.
    """
    if manifest is None:
        logger.warning("Manifest missing/unreadable; refusing to uninstall any system package.")
        return []
    return [
        record
        for record in manifest.components.values()
        if record.installed_by_collector and not record.preexisting
    ]


def mark_drm_initialized(path: Path = DEFAULT_MANIFEST_PATH) -> InstallManifest:
    """Atomically set ``drm_initialized=True`` in an existing manifest."""
    updated: InstallManifest = replace(load_manifest(path), drm_initialized=True)
    save_manifest_atomic(updated, path)
    return updated


def _prompt_validated(
    prompt_text: str,
    default: str,
    validator: Callable[[str], str],
    input_fn: Callable[[str], str],
) -> str:
    """Loop interactively until ``validator`` accepts the user input (or default)."""
    while True:
        raw: str = input_fn(f"{prompt_text} [{default}]: ").strip() or default
        try:
            return validator(raw)
        except ValueError as exc:
            print(f"  Invalid: {exc}")


def prompt_contributor_profile(
    *,
    existing: InstallManifest | None,
    firefox_binary: str,
    chrome_binary: str | None,
    input_fn: Callable[[str], str] | None = None,
) -> ContributorProfile:
    """Collect and validate contributor onboarding fields with idempotent defaults."""
    reader: Callable[[str], str] = input_fn or input
    prev: ContributorProfile | None = existing.contributor_profile if existing else None
    alias: str = _prompt_validated(
        "Contributor alias (^contrib_XX$, e.g. contrib_04)",
        prev.contributor_alias if prev else "contrib_01",
        validate_contributor_alias,
        reader,
    )
    isp_tag: str = _prompt_validated(
        "ISP tag (e.g. pldt_fiber, converge_fiber, globe_5g)",
        prev.isp_tag if prev else "pldt_fiber",
        lambda v: validate_slug(v, "isp_tag"),
        reader,
    )
    net_tag: str = _prompt_validated(
        "Network group tag (same tag for devices on same home Wi-Fi, e.g. home_01_pldt)",
        prev.network_group_tag if prev else "home_01_pldt",
        lambda v: validate_slug(v, "network_group_tag"),
        reader,
    )
    link_raw: str = _prompt_validated(
        "Link type (wifi / ethernet / hotspot)",
        prev.link_type.value if prev else "wifi",
        lambda v: LinkType(v.strip().lower()).value,
        reader,
    )
    default_nf: str = "y" if (prev is None or prev.has_netflix) else "n"
    raw_nf: str = (
        reader(
            f"Do you have a Netflix login for Multimedia quota? [y/n] [{default_nf}]: "
        ).strip().lower()
        or default_nf
    )
    return ContributorProfile(
        contributor_alias=alias,
        browser="firefox",
        browser_binary=firefox_binary,
        isp_tag=isp_tag,
        network_group_tag=net_tag,
        link_type=LinkType(link_raw),
        has_netflix=raw_nf.startswith("y"),
        chrome_binary=chrome_binary or None,
    )


def _parse_components_json(
    raw_json: str,
    *,
    venv_dir: str,
    profile_dir: str,
    chrome_profile_dir: str,
) -> dict[str, ComponentRecord]:
    """Build component records from setup script JSON plus collector-owned directories."""
    raw_obj: Any = json.loads(raw_json)
    if not isinstance(raw_obj, dict):
        raise ManifestError("components JSON must be an object.")
    components: dict[str, ComponentRecord] = {
        str(name): _parse_component(str(name), rec) for name, rec in raw_obj.items()
    }
    for name, dir_path in (
        ("collector_venv", venv_dir),
        ("browser_profile", profile_dir),
        ("chrome_profile", chrome_profile_dir),
    ):
        components[name] = ComponentRecord(
            name=name,
            preexisting=False,
            installed_by_collector=True,
            path=dir_path,
        )
    return components


def _resolve_offload_snapshot(offload_json: str | None) -> NicOffloadSnapshot:
    """Parse provided Windows offload JSON or snapshot the active Linux interface live."""
    if offload_json:
        raw_offload: Any = json.loads(offload_json)
        if not isinstance(raw_offload, dict):
            raise ManifestError("offload JSON must be an object.")
        return _parse_nic_offloads(raw_offload)

    from collector.capture import resolve_active_interface
    from collector.preflight import inspect_nic_offloads

    iface = resolve_active_interface()
    offloads = inspect_nic_offloads(iface.name)
    return NicOffloadSnapshot(adapter_name=iface.name, flags=dict(offloads.flags))


def _cli_onboard(args: argparse.Namespace) -> int:
    """Shared interactive onboarding handler invoked by setup.sh and setup.ps1."""
    from collector.browser import ensure_chrome_profile, ensure_firefox_profile

    manifest_path: Path = args.manifest
    existing: InstallManifest | None = None
    if manifest_path.is_file():
        try:
            existing = load_manifest(manifest_path)
            print(f"[INFO] Loaded existing manifest (idempotent mode): {manifest_path}")
        except ManifestError:
            existing = None

    profile: ContributorProfile = prompt_contributor_profile(
        existing=existing,
        firefox_binary=args.firefox_bin,
        chrome_binary=args.chrome_bin or None,
    )
    components: dict[str, ComponentRecord] = _parse_components_json(
        args.components_json,
        venv_dir=args.venv_dir,
        profile_dir=args.profile_dir,
        chrome_profile_dir=args.chrome_profile_dir,
    )
    nic_snapshot: NicOffloadSnapshot = _resolve_offload_snapshot(args.offload_json)

    updated = InstallManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        os=OsName(args.os),
        created_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        contributor_profile=profile,
        components=components,
        nic_offloads_original=nic_snapshot,
        drm_initialized=False,
    )
    final_manifest: InstallManifest = merge_manifest_idempotent(existing, updated)
    save_manifest_atomic(final_manifest, manifest_path)
    ensure_firefox_profile(Path(args.profile_dir), Path(args.downloads_dir))
    ensure_chrome_profile(Path(args.chrome_profile_dir), Path(args.downloads_dir))
    print(f"[OK] Saved install manifest to {manifest_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for shared setup onboarding and manifest queries."""
    parser = argparse.ArgumentParser(description="ppqos install_manifest.json helper CLI.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    onb = subparsers.add_parser("onboard")
    onb.add_argument("--os", choices=[OsName.LINUX.value, OsName.WINDOWS.value], required=True)
    onb.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    onb.add_argument("--venv-dir", required=True)
    onb.add_argument("--profile-dir", required=True)
    onb.add_argument("--chrome-profile-dir", required=True)
    onb.add_argument("--downloads-dir", required=True)
    onb.add_argument("--firefox-bin", required=True)
    onb.add_argument("--chrome-bin", default="")
    onb.add_argument("--components-json", required=True)
    onb.add_argument("--offload-json", default=None)

    ghn = subparsers.add_parser("get-has-netflix")
    ghn.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)

    drm = subparsers.add_parser("mark-drm-initialized")
    drm.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)

    args: argparse.Namespace = parser.parse_args(argv)
    if args.command == "onboard":
        return _cli_onboard(args)
    if args.command == "get-has-netflix":
        has_nf: bool = load_manifest(args.manifest).contributor_profile.has_netflix
        print("true" if has_nf else "false")
        return 0
    mark_drm_initialized(args.manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
