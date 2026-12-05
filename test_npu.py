import unittest
from unittest.mock import patch

import npu


SAMPLE = """
| 0 | Ascend950DT | OK | 717.6 50 0 / 0 |
|   |             | NA | 94 0 / 0 74860 / 98304 |
| NPU ID | Process id | Process name | Process memory(MB) |
| 0 | 1431866 | sglangschedul | 1751 |
"""


class NpuTests(unittest.TestCase):
    def test_busy_device_and_directory(self):
        with patch.object(npu, "execute", side_effect=[
            SAMPLE, '{"1431866": {"cwd": "/workspace/train", "executable": "/usr/bin/python3"}}'
        ]):
            result = npu.collect(None)
        self.assertEqual(result["devices"][0]["occupation"], "被占用")
        self.assertEqual(result["devices"][0]["memory"], "74860 / 98304")
        self.assertEqual(result["processes"][0]["cwd"], "/workspace/train")

    def test_idle_device(self):
        raw = SAMPLE.replace("| 0 | 1431866 | sglangschedul | 1751 |", "").replace("94 0", "0 0")
        result = npu.parse(raw)
        self.assertEqual(result["devices"][0]["occupation"], "未发现占用进程")

    def test_unknown_format_preserves_raw(self):
        with patch.object(npu, "execute", return_value="unsupported output"):
            result = npu.collect(None)
        self.assertTrue(result["warning"])
        self.assertEqual(result["raw"], "unsupported output")

    def test_directory_failure_preserves_devices(self):
        with patch.object(npu, "execute", side_effect=[SAMPLE, RuntimeError("denied")]):
            result = npu.collect(None)
        self.assertEqual(len(result["devices"]), 1)
        self.assertIn("denied", result["warning"])


if __name__ == "__main__":
    unittest.main()
