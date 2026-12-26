import gc
import os
import runpy
import shlex
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core import ssh_auth, storage


class MacOSCompatTests(unittest.TestCase):
    def tearDown(self):
        gc.collect()

    def test_upgrade_keeps_existing_mac_config_path(self):
        with patch.object(storage.sys, "platform", "darwin"):
            self.assertEqual(storage.config_path(), Path.home() / "Library/Application Support/AscendMonitor/machines.json")

    def test_monitor_build_terminal_ssh_command_quotes_spaces_and_quotes_safely(self):
        module = runpy.run_path(str(Path(__file__).resolve().parent.parent / "monitor.pyw"))
        root = tk.Tk()
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                key_file = Path(tmpdir) / "my 'mac' key"
                key_file.write_text("dummy", encoding="utf-8")
                with patch.object(storage, "load", return_value=[]), \
                        patch.object(storage, "load_groups", return_value={"groups": [], "active_group": storage.ALL_GROUP}):
                    app = module["Monitor"](root)
                    app.persist = Mock()
                    app.persist_groups = Mock()
                    row = {
                        "target": ("10.10.1.2", 2222, "root"),
                        "password": "pw",
                        "key": "known",
                        "ssh_key_path": str(key_file),
                        "exclusive": None,
                    }
                    cmd = app.build_terminal_ssh_command(row)
                    self.assertEqual(cmd[0], "osascript")
                    self.assertIn("--", cmd)
                    ssh_cmd = cmd[-1]
                    parsed = shlex.split(ssh_cmd)
                    self.assertEqual(parsed, ["ssh", "-i", str(key_file), "-p", "2222", "root@10.10.1.2"])
        finally:
            root.destroy()
            gc.collect()

    def test_smoke_test_initializes_gui_and_storage_cleanly(self):
        module = runpy.run_path(str(Path(__file__).resolve().parent.parent / "monitor.pyw"))
        module["run_smoke_test"]()
        gc.collect()


if __name__ == "__main__":
    unittest.main()
