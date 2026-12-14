import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.app_detector import AppDetector
from core.boot_diagnostics import BootDiagnostics
from core.cleaner import SafeCleaner
from core.models import CleanStrategy, ModuleType, SafetyLevel, ScanItem
from core.ram_optimizer import AppRamGroup, RamOptimizer
from core.scanner import SystemDataScanner
from core.security_scanner import (
    _get_codesign_publisher,
    get_ignored_paths,
    get_macos_security_posture,
    ignore_finding_path,
    remove_ignored_path,
)
from core.utils import (
    add_custom_project_root,
    add_excluded_path,
    apply_reversible_defaults_bool,
    fast_dir_size,
    format_age,
    format_size,
    get_apfs_disk_usage,
    get_cleaning_history,
    get_project_roots,
    has_recorded_tweaks,
    is_path_excluded,
    record_cleaning_event,
    remove_excluded_path,
    revert_macos_optimizations,
)


class AeroCoreTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp_dir.cleanup)
        self.old_aero_dir = os.environ.get("AERO_DATA_DIR")
        os.environ["AERO_DATA_DIR"] = os.path.join(self.tmp_dir.name, "aero_data")

    def tearDown(self) -> None:
        if self.old_aero_dir is None:
            os.environ.pop("AERO_DATA_DIR", None)
        else:
            os.environ["AERO_DATA_DIR"] = self.old_aero_dir

    def test_fast_dir_size_deduplicates_hardlinks_by_dev_and_ino(self) -> None:
        folder = Path(self.tmp_dir.name) / "hardlink_test"
        folder.mkdir()
        file_a = folder / "a.bin"
        file_b = folder / "b.bin"
        payload = b"x" * 65536
        file_a.write_bytes(payload)
        os.link(file_a, file_b)

        single_size = fast_dir_size(str(folder))
        # Hard link must not double physical byte count
        st = os.stat(file_a)
        expected = st.st_blocks * 512 if hasattr(st, "st_blocks") else len(payload)
        self.assertEqual(single_size, expected)

    def test_exclusions_history_and_project_roots(self) -> None:
        sample_dir = Path(self.tmp_dir.name) / "my_custom_cache"
        sample_dir.mkdir()
        sub_file = sample_dir / "nested"
        sub_file.mkdir()

        ok, _ = add_excluded_path(str(sample_dir))
        self.assertTrue(ok)
        self.assertTrue(is_path_excluded(str(sample_dir)))
        self.assertTrue(is_path_excluded(str(sub_file)))

        remove_excluded_path(str(sample_dir))
        self.assertFalse(is_path_excluded(str(sample_dir)))

        custom_proj = Path(self.tmp_dir.name) / "MyProjects"
        custom_proj.mkdir()
        roots = add_custom_project_root(str(custom_proj))
        self.assertTrue(any(os.path.realpath(r) == os.path.realpath(custom_proj) for r in roots))
        self.assertTrue(any(os.path.realpath(r) == os.path.realpath(custom_proj) for r in get_project_roots()))

        record_cleaning_event(1024 * 1024 * 50, 3, action="Test Clean")
        total_freed, events = get_cleaning_history()
        self.assertEqual(total_freed, 50 * 1024 * 1024)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["items_count"], 3)

    @patch("core.utils.subprocess.run")
    def test_reversible_defaults_backup_and_restore(self, mock_run: MagicMock) -> None:
        # Simulate key did not exist originally (returncode=1)
        read_resp = MagicMock(returncode=1, stdout="")
        write_resp = MagicMock(returncode=0, stdout="")
        mock_run.side_effect = [read_resp, write_resp, write_resp]

        self.assertFalse(has_recorded_tweaks())
        apply_reversible_defaults_bool("com.example.test", "DemoFlag", True)
        self.assertTrue(has_recorded_tweaks())

        ok, _ = revert_macos_optimizations()
        self.assertTrue(ok)
        self.assertFalse(has_recorded_tweaks())
        # Should have deleted the key on revert because it didn't exist before
        last_call_args = mock_run.call_args_list[-1][0][0]
        self.assertEqual(last_call_args, ["defaults", "delete", "com.example.test", "DemoFlag"])

    @patch("core.cleaner.send2trash")
    def test_safe_cleaner_protects_roots_and_handles_strategies(self, mock_trash: MagicMock) -> None:
        # 1. Attempt to DELETE_ITEM on a protected root (e.g., ~/Library/Caches) -> MUST be blocked
        protected_path = os.path.expanduser("~/Library/Caches")
        bad_item = ScanItem(
            id="bad_root",
            name="Caches Root",
            path=protected_path,
            abbreviated_path="~/Library/Caches",
            size_bytes=5000,
            module=ModuleType.CACHES_LOGS,
            clean_strategy=CleanStrategy.DELETE_ITEM,
        )
        res_bad = SafeCleaner.clean_items([bad_item])
        self.assertEqual(res_bad.succeeded_ids, [])
        self.assertEqual(res_bad.errors_skipped, 1)
        mock_trash.assert_not_called()

        # 2. DELETE_CONTENTS keeps parent folder and trashes only children
        cache_parent = Path(self.tmp_dir.name) / "DerivedData"
        cache_parent.mkdir()
        child_1 = cache_parent / "build_a"
        child_2 = cache_parent / "build_b"
        child_1.mkdir()
        child_2.mkdir()

        contents_item = ScanItem(
            id="ok_contents",
            name="DerivedData",
            path=str(cache_parent),
            abbreviated_path=str(cache_parent),
            size_bytes=2048,
            module=ModuleType.DEV_JUNK,
            clean_strategy=CleanStrategy.DELETE_CONTENTS,
        )
        res_ok = SafeCleaner.clean_items([contents_item])
        self.assertEqual(res_ok.succeeded_ids, ["ok_contents"])
        self.assertEqual(mock_trash.call_count, 2)
        self.assertTrue(cache_parent.is_dir())

    def test_app_detector_avoids_false_positive_safe_on_unknown_folders(self) -> None:
        detector = AppDetector()
        detector.installed_app_names = {"aero", "googlechrome"}
        detector.installed_bundle_ids = {"com.aero.systemcleaner", "com.google.chrome"}
        detector.bundle_to_app_name = {"com.google.chrome": "Google Chrome"}

        # Installed app -> INSTALLED_APP
        lvl_active, _, _, _ = detector.classify_app_remnant("Google", "Application Support")
        self.assertEqual(lvl_active, SafetyLevel.INSTALLED_APP)

        # Known uninstalled app (e.g., Spotify not in installed sets) -> SAFE
        lvl_orphan, _, _, _ = detector.classify_app_remnant("Spotify", "Application Support")
        self.assertEqual(lvl_orphan, SafetyLevel.SAFE)

        # Unknown / unlisted custom folder -> MUST be REVIEW (never blindly SAFE!)
        lvl_unknown, _, _, _ = detector.classify_app_remnant("SomeCustomCliPluginData", "Application Support")
        self.assertEqual(lvl_unknown, SafetyLevel.REVIEW)

        # Broken LaunchAgent pointing to missing binary -> SAFE
        broken_plist = Path(self.tmp_dir.name) / "com.uninstalled.ghost.plist"
        with open(broken_plist, "wb") as fh:
            plistlib.dump({"Label": "com.uninstalled.ghost", "Program": "/Applications/GhostApp.app/Contents/MacOS/Ghost"}, fh)
        la_res = detector.inspect_launch_agent(str(broken_plist))
        self.assertIsNotNone(la_res)
        self.assertEqual(la_res[0], SafetyLevel.SAFE)

    @patch("core.ram_optimizer.os.kill")
    @patch("core.ram_optimizer.subprocess.run")
    def test_ram_optimizer_falls_back_to_sigterm_when_osascript_fails(
        self, mock_run: MagicMock, mock_kill: MagicMock
    ) -> None:
        # Simulate osascript returning non-zero exit code
        mock_run.return_value = MagicMock(returncode=1)
        grp = AppRamGroup(
            app_name="NonScriptableHelper",
            category="Segundo Plano",
            total_rss_bytes=100 * 1024 * 1024,
            process_count=1,
            pids=[99991],
            is_recyclable_daemon=False,
            is_protected=False,
            description="Test process",
        )
        ok, freed, _ = RamOptimizer.free_process_group(grp)
        self.assertTrue(ok)
        self.assertEqual(freed, 100 * 1024 * 1024)
        mock_kill.assert_called_once()

        # Protected process group must never be killed
        prot = AppRamGroup(
            app_name="WindowServer",
            category="Servicio macOS",
            total_rss_bytes=200 * 1024 * 1024,
            process_count=1,
            pids=[123],
            is_recyclable_daemon=False,
            is_protected=True,
            description="Protected",
        )
        ok_p, _, _ = RamOptimizer.free_process_group(prot)
        self.assertFalse(ok_p)

    @patch("core.boot_diagnostics.is_apple_silicon", return_value=True)
    @patch("core.boot_diagnostics.subprocess.check_output", return_value="FileVault is On.\n")
    def test_boot_diagnostics_filevault_on_apple_silicon_is_ok(
        self, _mock_fv: MagicMock, _mock_as: MagicMock
    ) -> None:
        card = BootDiagnostics._check_filevault_and_nvram()
        self.assertEqual(card.status, "ok")
        self.assertIn("FileVault Activo", card.metric_text)

    @patch("core.security_scanner.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="codesign", timeout=5))
    def test_security_codesign_fails_closed_and_allowlist_roundtrip(self, _mock_sub: MagicMock) -> None:
        dummy_bin = Path(self.tmp_dir.name) / "suspicious_bin"
        dummy_bin.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

        valid, reason = _get_codesign_publisher(str(dummy_bin))
        self.assertFalse(valid)
        self.assertIn("No se pudo verificar", reason)

        ignore_finding_path(str(dummy_bin))
        self.assertIn(str(dummy_bin), get_ignored_paths())
        remove_ignored_path(str(dummy_bin))
        self.assertNotIn(str(dummy_bin), get_ignored_paths())

        posture = get_macos_security_posture()
        self.assertIsInstance(posture.sip_enabled, bool)

    def test_helpers_and_modular_ui_imports(self) -> None:
        self.assertEqual(format_size(0), "0 B")
        self.assertEqual(format_size(1024 ** 3), "1.00 GB")
        self.assertEqual(format_size(1000 ** 3, decimal=True), "1.00 GB")
        self.assertEqual(format_age(0), "")
        disk = get_apfs_disk_usage("/")
        self.assertGreater(disk.total_bytes, 0)
        self.assertGreaterEqual(disk.free_bytes, 0)
        self.assertLessEqual(disk.free_bytes, disk.total_bytes)

        scanner = SystemDataScanner()
        d1 = Path(self.tmp_dir.name) / "p1"
        d2 = Path(self.tmp_dir.name) / "p2"
        d1.mkdir()
        d2.mkdir()
        (d1 / "data.bin").write_bytes(b"a" * 8192)
        (d2 / "data.bin").write_bytes(b"b" * 16384)
        measured = scanner._parallel_measure([str(d1), str(d2)])
        self.assertGreater(measured[str(d2)], 0)
        self.assertGreater(measured[str(d1)], 0)

        scanner.cancel()
        self.assertTrue(scanner.is_cancelled())
        self.assertEqual(scanner._parallel_measure([str(d1)]), {})

        # Verify modular UI architecture imports cleanly without syntax or circular import issues
        import ui.app_window
        import ui.dialogs
        import ui.theme
        import ui.views.boot_view
        import ui.views.cleaner_view
        import ui.views.ram_view
        import ui.views.security_view

        self.assertTrue(hasattr(ui.app_window, "AeroSystemCleanerApp"))


if __name__ == "__main__":
    unittest.main()
