"""Acceptance tests for install_manifest.json safety, idempotency, and alias rules."""

from __future__ import annotations

import getpass
import json
import socket
from pathlib import Path

import pytest

from collector.manifest import (
    ManifestError,
    components_to_uninstall,
    load_manifest,
    merge_manifest_idempotent,
    save_manifest_atomic,
    validate_contributor_alias,
)
from collector.manifest import (
    main as manifest_main,
)
from collector.schemas import (
    MANIFEST_SCHEMA_VERSION,
    ComponentRecord,
    ContributorProfile,
    InstallManifest,
    LinkType,
    NicOffloadSnapshot,
    OsName,
)


def _sample_windows_manifest(*, has_netflix: bool = True) -> InstallManifest:
    """Build a realistic Windows install manifest matching Spec 01 §2."""
    return InstallManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        os=OsName.WINDOWS,
        created_utc="2026-12-07T12:00:00Z",
        contributor_profile=ContributorProfile(
            contributor_alias="contrib_04",
            browser="firefox",
            browser_binary=r"C:\Program Files\Mozilla Firefox\firefox.exe",
            isp_tag="pldt_fiber",
            network_group_tag="home_04_pldt",
            link_type=LinkType.WIFI,
            has_netflix=has_netflix,
            chrome_binary=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
        components={
            "wireshark_tshark": ComponentRecord(
                name="wireshark_tshark",
                preexisting=False,
                installed_by_collector=True,
                installer="winget",
                package_id="WiresharkFoundation.Wireshark",
            ),
            "npcap": ComponentRecord(
                name="npcap",
                preexisting=False,
                installed_by_collector=True,
                installer="winget_interactive",
                package_id="Insecure.Npcap",
                uninstaller_path=r"C:\Program Files\Npcap\uninstall.exe",
            ),
            "firefox": ComponentRecord(
                name="firefox",
                preexisting=True,
                installed_by_collector=False,
                path=r"C:\Program Files\Mozilla Firefox\firefox.exe",
            ),
            "python3": ComponentRecord(
                name="python3",
                preexisting=True,
                installed_by_collector=False,
                path=r"C:\Users\alex\AppData\Local\Programs\Python\Python312\python.exe",
            ),
        },
        nic_offloads_original=NicOffloadSnapshot(
            adapter_name="Wi-Fi",
            interface_guid="{11111111-2222-3333-4444-555555555555}",
            flags={
                "lso_v2_ipv4": "Enabled",
                "lso_v2_ipv6": "Enabled",
                "rsc_ipv4": "Enabled",
                "rsc_ipv6": "Enabled",
                "uso_ipv4": "Enabled",
                "uso_ipv6": "Enabled",
                "uro": "Enabled",
            },
        ),
        drm_initialized=True,
    )


def test_preexisting_tools_never_uninstalled_and_npcap_tracked_separately() -> None:
    manifest: InstallManifest = _sample_windows_manifest()
    uninstall_names: list[str] = [rec.name for rec in components_to_uninstall(manifest)]
    assert uninstall_names == ["wireshark_tshark", "npcap"]
    assert "firefox" not in uninstall_names
    assert "python3" not in uninstall_names

    npcap_rec: ComponentRecord = manifest.components["npcap"]
    assert npcap_rec.uninstaller_path == r"C:\Program Files\Npcap\uninstall.exe"


def test_double_setup_preserves_run1_installed_by_collector() -> None:
    run1: InstallManifest = _sample_windows_manifest()
    # Simulate Run 2 probing tools that Run 1 installed and mistakenly seeing them as preexisting
    run2_probe = InstallManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        os=OsName.WINDOWS,
        created_utc="2026-12-08T01:00:00Z",
        contributor_profile=run1.contributor_profile,
        components={
            "wireshark_tshark": ComponentRecord(
                name="wireshark_tshark",
                preexisting=True,
                installed_by_collector=False,
            ),
            "npcap": ComponentRecord(
                name="npcap",
                preexisting=True,
                installed_by_collector=False,
            ),
            "firefox": ComponentRecord(
                name="firefox",
                preexisting=True,
                installed_by_collector=False,
            ),
        },
        nic_offloads_original=NicOffloadSnapshot(
            adapter_name="Wi-Fi",
            flags={"lso_v2_ipv4": "Disabled"},
        ),
        drm_initialized=True,
    )

    merged: InstallManifest = merge_manifest_idempotent(run1, run2_probe)
    uninstall_names: set[str] = {rec.name for rec in components_to_uninstall(merged)}
    assert uninstall_names == {"wireshark_tshark", "npcap"}
    assert merged.nic_offloads_original.flags["lso_v2_ipv4"] == "Enabled"


def test_missing_or_corrupt_manifest_refuses_all_uninstalls(tmp_path: Path) -> None:
    assert components_to_uninstall(None) == []

    missing_path: Path = tmp_path / "install_manifest.json"
    with pytest.raises(ManifestError):
        load_manifest(missing_path)

    bad_path: Path = tmp_path / "corrupt.json"
    bad_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ManifestError):
        load_manifest(bad_path)


def test_manifest_roundtrip_and_has_netflix_backward_compat(tmp_path: Path) -> None:
    manifest_path: Path = tmp_path / "install_manifest.json"
    original: InstallManifest = _sample_windows_manifest(has_netflix=False)
    save_manifest_atomic(original, manifest_path)

    loaded: InstallManifest = load_manifest(manifest_path)
    assert loaded.contributor_profile.has_netflix is False
    assert loaded.contributor_profile.chrome_binary == r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    assert loaded.components["npcap"].uninstaller_path == r"C:\Program Files\Npcap\uninstall.exe"

    # Strip has_netflix and chrome_binary to verify Spec 01 §2 backward compatibility
    raw_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    del raw_obj["contributor_profile"]["has_netflix"]
    del raw_obj["contributor_profile"]["chrome_binary"]
    manifest_path.write_text(json.dumps(raw_obj), encoding="utf-8")
    compat_loaded: InstallManifest = load_manifest(manifest_path)
    assert compat_loaded.contributor_profile.has_netflix is True
    assert compat_loaded.contributor_profile.chrome_binary is None


def test_contributor_alias_validation_accepts_contrib_and_rejects_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert validate_contributor_alias("contrib_04") == "contrib_04"
    assert validate_contributor_alias("contrib_123") == "contrib_123"

    for bad_alias in ("juan_delacruz", "contrib_1", "contrib_1234", "alex", getpass.getuser(), socket.gethostname()):
        with pytest.raises(ValueError):
            validate_contributor_alias(bad_alias)

    monkeypatch.setattr("collector.manifest._current_os_username", lambda: "contrib_09")
    with pytest.raises(ValueError):
        validate_contributor_alias("contrib_09")


def test_manifest_cli_onboard_idempotency_and_drm_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path: Path = tmp_path / "install_manifest.json"
    answers = iter(["contrib_05", "converge_fiber", "home_05_converge", "wifi", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    comps_run1: str = json.dumps(
        {
            "wireshark_tshark": {
                "preexisting": False,
                "installed_by_collector": True,
                "installer": "winget",
                "package_id": "WiresharkFoundation.Wireshark",
            },
            "firefox": {
                "preexisting": True,
                "installed_by_collector": False,
                "path": r"C:\Program Files\Mozilla Firefox\firefox.exe",
            },
        }
    )
    offload_json: str = json.dumps(
        {"adapter_name": "Wi-Fi", "interface_guid": "{ABCD}", "lso_v2_ipv4": "Enabled", "uro": "Unsupported"}
    )
    rc: int = manifest_main(
        [
            "onboard",
            "--os",
            "windows",
            "--manifest",
            str(manifest_path),
            "--venv-dir",
            str(tmp_path / "venv"),
            "--profile-dir",
            str(tmp_path / "firefox_profile"),
            "--chrome-profile-dir",
            str(tmp_path / "chrome_profile"),
            "--downloads-dir",
            str(tmp_path / "downloads_tmp"),
            "--firefox-bin",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            "--chrome-bin",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "--components-json",
            comps_run1,
            "--offload-json",
            offload_json,
        ]
    )
    assert rc == 0
    assert (tmp_path / "firefox_profile" / "user.js").is_file()
    assert (tmp_path / "chrome_profile" / "Default" / "Preferences").is_file()

    assert manifest_main(["get-has-netflix", "--manifest", str(manifest_path)]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == "false"

    assert manifest_main(["mark-drm-initialized", "--manifest", str(manifest_path)]) == 0
    assert load_manifest(manifest_path).drm_initialized is True

    # Run 2 with empty inputs accepts idempotent defaults & preserves Run 1 installed_by_collector=True
    monkeypatch.setattr("builtins.input", lambda _prompt="": "")
    comps_run2: str = json.dumps(
        {
            "wireshark_tshark": {"preexisting": True, "installed_by_collector": False},
            "firefox": {"preexisting": True, "installed_by_collector": False},
        }
    )
    rc2: int = manifest_main(
        [
            "onboard",
            "--os",
            "windows",
            "--manifest",
            str(manifest_path),
            "--venv-dir",
            str(tmp_path / "venv"),
            "--profile-dir",
            str(tmp_path / "firefox_profile"),
            "--chrome-profile-dir",
            str(tmp_path / "chrome_profile"),
            "--downloads-dir",
            str(tmp_path / "downloads_tmp"),
            "--firefox-bin",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            "--chrome-bin",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "--components-json",
            comps_run2,
            "--offload-json",
            json.dumps({"adapter_name": "Wi-Fi", "lso_v2_ipv4": "Disabled"}),
        ]
    )
    assert rc2 == 0
    loaded = load_manifest(manifest_path)
    assert loaded.contributor_profile.contributor_alias == "contrib_05"
    assert loaded.contributor_profile.has_netflix is False
    assert loaded.drm_initialized is True
    assert loaded.nic_offloads_original.flags["lso_v2_ipv4"] == "Enabled"
    assert "wireshark_tshark" in {c.name for c in components_to_uninstall(loaded)}
