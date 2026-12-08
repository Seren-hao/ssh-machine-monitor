import unittest
from unittest.mock import MagicMock, patch
import npu


class ExecutionTests(unittest.TestCase):
    def test_secret_uses_stdin_only(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.return_value = False
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        npu.execute(transport, 'python3 -c example', stdin_secret='private-password')
        self.assertNotIn('private-password', channel.exec_command.call_args.args[0])
        channel.sendall.assert_called_once_with(b'"private-password"\n')
        channel.shutdown_write.assert_called_once()

    def test_secret_redacted_in_error_fields_and_split_callback(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.side_effect = [True, True, False]
        channel.recv.side_effect = [b'pri', b'vate-password']
        channel.recv_stderr_ready.side_effect = [True, False, False]
        channel.recv_stderr.return_value = b'private-password denied'
        channel.exit_status_ready.side_effect = [False, True]
        channel.recv_exit_status.return_value = 1
        progress = []
        with patch.object(npu.time, 'sleep'):
            with self.assertRaises(npu.CommandError) as error:
                npu.execute(transport, 'example', stdin_secret='private-password', on_output=progress.append)
        for value in (str(error.exception), error.exception.stdout, error.exception.stderr, ''.join(progress)):
            self.assertNotIn('private-password', value)
            self.assertIn('[已隐藏]', value)

    def test_timeout_phases_and_stderr_redaction(self):
        for suffix, expected in [("", "提权或命令启动阶段"),
                                 ("_READY", "执行环境已就绪"),
                                 ("_START", "命令执行阶段"),
                                 ("_END:0", "等待 SSH 通道退出")]:
            with self.subTest(stage=suffix):
                transport = MagicMock()
                channel = transport.open_session.return_value.__enter__.return_value
                channel.recv_ready.return_value = False
                channel.recv_stderr_ready.return_value = True
                channel.recv_stderr.return_value = ("__MONITOR_fixed" + suffix + "\nsecret diagnostic").encode()
                channel.exit_status_ready.return_value = False
                with patch.object(npu.uuid, "uuid4", return_value=MagicMock(hex="fixed")), \
                        patch.object(npu.time, "monotonic", side_effect=[0, 16]):
                    with self.assertRaises(TimeoutError) as error:
                        npu.execute(transport, "example", elevation={
                            "target": ("127.0.0.1", 22, "user"), "password": "secret"})
                self.assertIn(expected, str(error.exception))
                self.assertIn("[已隐藏] diagnostic", str(error.exception))
                self.assertNotIn("secret", str(error.exception))

    def test_delayed_exit_drains_output(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.side_effect = [False, True, False]
        channel.recv.return_value = b"delayed output"
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.side_effect = [False, True]
        channel.recv_exit_status.return_value = 0
        with patch.object(npu.time, "sleep"):
            self.assertEqual(npu.execute(transport, "example"), "delayed output")

    def test_timeout_keeps_operation_and_progress(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.return_value = True
        channel.recv.return_value = "正在同步磁盘\n".encode()
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = False
        progress = []
        with patch.object(npu.time, "monotonic", side_effect=[0, 181]):
            with self.assertRaises(TimeoutError) as error:
                npu.execute(transport, "example", timeout=180,
                            label="host 页缓存清理", on_output=progress.append)
        self.assertIn("host 页缓存清理", str(error.exception))
        self.assertIn("正在同步磁盘", str(error.exception))
        self.assertEqual(progress, ["正在同步磁盘\n"])
        transport.open_session.return_value.__exit__.assert_called_once()

    def test_normal_return_and_streaming(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.side_effect = [True, False]
        channel.recv.return_value = b"done\n"
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        progress = []
        self.assertEqual(npu.execute(transport, "example", on_output=progress.append), "done\n")
        self.assertEqual(progress, ["done\n"])


if __name__ == "__main__":
    unittest.main()
