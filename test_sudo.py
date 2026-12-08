import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock
import npu
import storage


class SudoTests(unittest.TestCase):
    def channel(self, stderr=b"", code=0):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.return_value = False
        channel.recv_stderr_ready.side_effect = [True, False]
        channel.recv_stderr.return_value = stderr
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = code
        return transport, channel

    def test_password_only_sent_on_prompt(self):
        transport, channel = self.channel(npu.SUDO_PROMPT.encode())
        npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "user"), "password": "secret"})
        channel.sendall.assert_called_once_with(b"secret\n")
        self.assertNotIn("secret", channel.exec_command.call_args.args[0])

    def test_password_not_sent_for_passwordless_rule(self):
        transport, channel = self.channel()
        npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "user"), "password": "secret"})
        channel.sendall.assert_not_called()

    def test_denied_sudo_reports_failure(self):
        transport, channel = self.channel(b"sudo: a password is required", 1)
        with self.assertRaises(npu.SudoError):
            npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "user"), "password": "secret"})
        self.assertIn("-- su - root -c ", channel.exec_command.call_args.args[0])

    def test_root_executes_directly(self):
        transport, channel = self.channel()
        npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "root"), "password": "secret"})
        channel.exec_command.assert_called_once_with("id -u")
        channel.sendall.assert_not_called()

    def test_sudo_credentials_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            row = dict(target=("127.0.0.1", 22, "user"), key=None, password="ssh",
                       sudo_mode="密码", sudo_password="different-secret")
            storage.save([row], path)
            self.assertNotIn("different-secret", path.read_text())
            self.assertNotIn("sudo_password", storage.load(path)[0])


if __name__ == "__main__":
    unittest.main()
