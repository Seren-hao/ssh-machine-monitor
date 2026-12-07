import io
import shlex
import unittest
from unittest.mock import mock_open, patch
import actions


class ActionTests(unittest.TestCase):
    def test_cache_scope(self):
        command = actions.command("cache")
        self.assertIn("&& sync &&", command)
        self.assertIn("printf '1\\n' > /proc/sys/vm/drop_caches", command)
        self.assertLess(command.index("阶段 1/2"), command.index("&& sync"))
        self.assertLess(command.index("阶段 2/2"), command.index("/proc/sys/vm/drop_caches"))

    def test_wall_is_literal(self):
        message = "请勿占卡\n$(touch /tmp/example); 'test'"
        self.assertEqual(shlex.split(actions.command("wall", message=message)),
                         ["printf", "%s\\n", message, "|", "wall"])

    def test_changed_identity_never_signaled(self):
        script = shlex.split(actions.command("kill", [{"pid": 123, "starttime": "456"}]))[2]
        stat = "123 (process) " + " ".join(["0"] * 19 + ["999"])
        with patch("os.pidfd_open", create=True, return_value=5), patch("os.close"), \
                patch("builtins.open", mock_open(read_data=stat)), \
                patch("signal.pidfd_send_signal", create=True) as send, \
                patch("sys.stdout", new_callable=io.StringIO):
            exec(script, {})
        send.assert_not_called()

    def test_matching_identity_signaled(self):
        script = shlex.split(actions.command("kill", [{"pid": 123, "starttime": "456"}]))[2]
        stat = "123 (process) " + " ".join(["0"] * 19 + ["456"])
        with patch("os.pidfd_open", create=True, return_value=5), patch("os.close"), \
                patch("builtins.open", mock_open(read_data=stat)), \
                patch("signal.pidfd_send_signal", create=True) as send, \
                patch("sys.stdout", new_callable=io.StringIO):
            exec(script, {})
        send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
