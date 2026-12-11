import base64
import json
import runpy
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import exclusive
import npu
import storage

SAMPLE_PUBKEY = "ssh-ed25519 " + base64.b64encode(b"0" * 32).decode() + " me@laptop"


class ExclusiveValidationTests(unittest.TestCase):
    def test_password_generation_and_validation(self):
        pw = exclusive.generate_temp_password(20)
        self.assertEqual(len(pw), 20)
        self.assertEqual(exclusive.validate_temp_password(pw), pw)
        for bad in ("", "123", "abc\ndef", "bad\x00pass"):
            with self.assertRaises(ValueError):
                exclusive.validate_temp_password(bad)

    def test_public_key_validation(self):
        normalized = exclusive.validate_public_keys(f"# comment\n\n{SAMPLE_PUBKEY}\n")
        self.assertEqual(normalized, SAMPLE_PUBKEY + "\n")
        for bad in ("", "# only comment", "ssh-ed25519 not_base64!!!", "invalid-type AAAA", f"{SAMPLE_PUBKEY}\x07"):
            with self.assertRaises(ValueError):
                exclusive.validate_public_keys(bad)

    def test_backup_dir_validation(self):
        self.assertEqual(
            exclusive.validate_backup_dir("/var/backups/ssh-monitor-exclusive/"),
            "/var/backups/ssh-monitor-exclusive",
        )
        for bad in ("relative/path", "/", "/root", "/root/.ssh", "/etc", "/tmp/../etc/bak", "/var/bak;rm -rf /"):
            with self.assertRaises(ValueError):
                exclusive.validate_backup_dir(bad)

    def test_generate_and_save_temp_keypair(self):
        private_pem, public_line, fp = exclusive.generate_temp_keypair("unit-test")
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", private_pem)
        self.assertTrue(public_line.startswith("ssh-ed25519 "))
        self.assertTrue(public_line.endswith(" unit-test"))
        self.assertTrue(fp.startswith("SHA256:"))
        self.assertEqual(exclusive.validate_public_keys(public_line), public_line + "\n")
        with tempfile.TemporaryDirectory() as directory:
            saved = exclusive.save_temp_private_key(private_pem, directory=directory, name="temp.key")
            self.assertTrue(Path(saved).is_file())
            self.assertEqual(Path(saved).read_text(encoding="utf-8"), private_pem)


class ExclusiveWorkflowTests(unittest.TestCase):
    def test_lock_machine_two_phase_and_no_secrets_in_command(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        stage_response = {
            "already_locked": False,
            "target_user": "root",
            "home_dir": "/root",
            "uid": 0,
            "gid": 0,
            "locked_at": "2026-12-10T07:00:00Z",
            "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
            "shadow_hash": "$6$salt$originalhash",
            "auth_keys_existed": True,
            "auth_keys_mode": 0o600,
            "auth_keys_sha256": "deadbeef",
            "auth_keys_b64": base64.b64encode(b"ssh-ed25519 AAAAC3... old@host\n").decode(),
            "auth_keys2_existed": False,
            "auth_keys2_mode": 0o600,
            "auth_keys2_sha256": "",
            "auth_keys2_b64": "",
        }
        apply_response = {
            "ok": True,
            "removed_ak2": False,
            "kicked": [{"pid": 2001, "cmdline": "sshd: root@pts/1", "signal": "SIGTERM"}],
            "kept_same_ip": [],
        }
        order = []
        sock, transport = MagicMock(), MagicMock()

        def fake_execute(_transport, command, **kwargs):
            if "backup_meta.json" in command and "already_locked" in command:
                order.append("stage")
                return json.dumps(stage_response)
            order.append("apply")
            self.assertNotIn("NewTempPass!99", command)
            self.assertNotIn(SAMPLE_PUBKEY, command)
            self.assertEqual(kwargs["stdin_payload"]["temp_password"], "NewTempPass!99")
            self.assertEqual(kwargs["stdin_payload"]["public_keys"], SAMPLE_PUBKEY + "\n")
            self.assertIn("NewTempPass!99", kwargs["redact_secrets"])
            self.assertIn("old-secret-password", kwargs["redact_secrets"])
            return json.dumps(apply_response)

        def fake_backup_ready(record):
            order.append("persist_local_backup")
            self.assertEqual(record["state"], "staged")
            self.assertEqual(record["original_password"], "old-secret-password")
            self.assertEqual(record["shadow_hash"], "$6$salt$originalhash")

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute), \
                patch.object(exclusive, "verify_password_login", return_value=True) as verify:
            result = exclusive.lock_machine(
                row,
                temp_password="NewTempPass!99",
                public_keys=SAMPLE_PUBKEY,
                on_backup_ready=fake_backup_ready,
            )

        self.assertEqual(order, ["stage", "persist_local_backup", "apply"])
        self.assertEqual(result["backup"]["state"], "locked")
        self.assertEqual(len(result["kicked"]), 1)
        self.assertTrue(result["verified"])
        verify.assert_called_once_with(row, "NewTempPass!99")

    def test_lock_aborts_when_remote_already_locked(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old", "key": "SHA256:abc"}
        sock, transport = MagicMock(), MagicMock()
        on_backup_ready = Mock()
        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", return_value=json.dumps({
                    "already_locked": True,
                    "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                })) as execute:
            with self.assertRaises(RuntimeError) as err:
                exclusive.lock_machine(row, "NewTempPass!99", SAMPLE_PUBKEY, on_backup_ready=on_backup_ready)
        self.assertIn("远端已存在独占备份", str(err.exception))
        execute.assert_called_once()
        on_backup_ready.assert_not_called()

    def test_lock_aborts_when_local_already_locked(self):
        row = {
            "target": ("10.0.0.1", 22, "root"),
            "password": "temp",
            "key": "SHA256:abc",
            "exclusive": {"state": "locked"},
        }
        with patch.object(exclusive, "_open_transport") as open_conn:
            with self.assertRaises(RuntimeError):
                exclusive.lock_machine(row, "NewTempPass!99", SAMPLE_PUBKEY)
        open_conn.assert_not_called()

    def test_restore_falls_back_to_original_password_auth(self):
        row = {
            "target": ("10.0.0.1", 22, "root"),
            "password": "NewTempPass!99",
            "key": "SHA256:abc",
            "exclusive": {
                "state": "staged",
                "target_user": "root",
                "backup_root": "/var/backups/ssh-monitor-exclusive",
                "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                "original_password": "old-secret-password",
                "shadow_hash": "$6$salt$originalhash",
                "auth_keys_existed": True,
                "auth_keys_mode": 0o600,
                "auth_keys_sha256": "abc",
                "auth_keys_b64": "",
                "temp_key_path": "C:/temp/exclusive.key",
            },
        }
        sock, transport = MagicMock(), MagicMock()
        with patch.object(exclusive, "_open_transport", side_effect=[RuntimeError("auth failed"), (sock, transport)]) as open_conn, \
                patch.object(npu, "execute", return_value=json.dumps({
                    "ok": True, "source": "remote", "authorized_keys": "restored",
                    "authorized_keys2": "removed", "password_method": "shadow_hash",
                    "cleaned_remote_backup": True,
                })) as execute, \
                patch.object(exclusive, "verify_password_login", return_value=True) as verify:
            result = exclusive.restore_machine(row)

        self.assertEqual(open_conn.call_count, 2)
        self.assertEqual(open_conn.call_args_list[0].kwargs["password"], "NewTempPass!99")
        self.assertEqual(open_conn.call_args_list[1].kwargs["password"], "old-secret-password")
        self.assertIn("old-secret-password", execute.call_args.kwargs["redact_secrets"])
        self.assertIn("$6$salt$originalhash", execute.call_args.kwargs["redact_secrets"])
        self.assertEqual(result["original_password"], "old-secret-password")
        self.assertTrue(result["verified"])
        verify.assert_called_once_with(row, "old-secret-password")

    def test_remote_scripts_are_valid_python(self):
        for cmd in (
            exclusive.build_stage_backup_command("root", "/var/backups/ssh-monitor-exclusive"),
            exclusive.build_apply_lock_command("root", "/var/backups/ssh-monitor-exclusive", True, True),
            exclusive.build_restore_command("root", "/var/backups/ssh-monitor-exclusive"),
        ):
            parts = shlex.split(cmd)
            self.assertEqual(parts[:2], ["python3", "-c"])
            compile(parts[2], "<remote_script>", "exec")


class ExclusiveIntegrationTests(unittest.TestCase):
    def test_npu_execute_stdin_payload_and_multi_secret_redaction(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.side_effect = [True, False, False]
        channel.recv.return_value = b"temp_secret leaked"
        channel.recv_stderr_ready.side_effect = [True, False, False]
        channel.recv_stderr.return_value = b"old_secret denied"
        channel.exit_status_ready.side_effect = [False, True]
        channel.recv_exit_status.return_value = 1
        progress = []
        with patch.object(npu.time, "sleep"):
            with self.assertRaises(npu.CommandError) as error:
                npu.execute(
                    transport,
                    "python3 -c pass",
                    stdin_payload={"pw": "temp_secret"},
                    redact_secrets=("temp_secret", "old_secret"),
                    on_output=progress.append,
                )
        channel.sendall.assert_called_once_with(b'{"pw": "temp_secret"}\n')
        for text in (str(error.exception), error.exception.stdout, error.exception.stderr, "".join(progress)):
            self.assertNotIn("temp_secret", text)
            self.assertNotIn("old_secret", text)

    def test_storage_encrypts_exclusive_backup_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "machines.json"
            backup = {
                "state": "locked",
                "original_password": "OrigRootPassword!1",
                "shadow_hash": "$6$salt$supersecrethash",
                "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                "temp_key_path": "C:/keys/temp.key",
            }
            storage.save([dict(target=("127.0.0.1", 22, "root"), password="TempPassword!2",
                               key="SHA256:test", exclusive=backup)], path)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("OrigRootPassword!1", raw)
            self.assertNotIn("supersecrethash", raw)
            self.assertNotIn("TempPassword!2", raw)
            loaded = storage.load(path)[0]
            self.assertEqual(loaded["password"], "TempPassword!2")
            self.assertEqual(loaded["exclusive"], backup)

    def test_monitor_exclusive_column_stale_generation_and_edit_preservation(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            backup = {"state": "locked", "original_password": "orig", "remote_backup_dir": "/var/backups/test/root"}
            app.insert(dict(target=("127.0.0.1", 22, "root"), password="temp",
                            key="known", due=float("inf"), exclusive=backup))
            self.assertEqual(app.table.set("1", "独占状态"), "已独占")
            self.assertIn("已独占 1 台", app.summary.cget("text"))
            self.assertEqual(str(app.operation_popup.entrycget("一键恢复解锁…", "state")), "normal")

            # Stale generation event must be ignored so credential rotation never increments failure count.
            app.targets["1"]["generation"] = 2
            app.events.put(("1", "认证失败", None, False, None, "等待采集", 1))
            app.tick()
            self.assertEqual(app.targets["1"]["failures"], 0)

            # Editing same target preserves exclusive backup.
            app.table.selection_set("1")
            app.edit()
            app.add()
            self.assertEqual(app.targets["2"]["exclusive"], backup)
            self.assertEqual(app.table.set("2", "独占状态"), "已独占")
        finally:
            root.destroy()

    def test_single_shot_reconnect_attempts_once_and_recovers(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.insert(dict(target=("127.0.0.1", 22, "root"), password="test",
                            key="known", paused=True, failures=4, due=float("inf")))
            row = app.targets["1"]
            app.table.selection_set("1")
            self.assertEqual(str(app.operation_popup.entrycget("重新连接", "state")), "normal")

            with patch.object(module["threading"], "Thread") as thread:
                app.reconnect_selected()
                app.tick()
                self.assertEqual(thread.call_count, 1)
                self.assertTrue(row["single_retry"])
                # First single-shot reconnect fails -> must immediately pause without retrying.
                app.events.put(("1", "认证失败", None, False, None, "等待采集", row["generation"]))
                app.tick()
                self.assertTrue(row["paused"])
                self.assertEqual(row["due"], float("inf"))
                self.assertEqual(app.table.set("1", "连接状态"), "已暂停 · 重连失败")
                app.tick()
                self.assertEqual(thread.call_count, 1)

                # Another single-shot reconnect succeeds -> clears failure count and resumes monitoring.
                app.reconnect_selected()
                app.tick()
                self.assertEqual(thread.call_count, 2)
                app.events.put(("1", "连接成功", None, False, None, "采集成功", row["generation"]))
                app.tick()
                self.assertFalse(row["paused"])
                self.assertEqual(row["failures"], 0)
                self.assertEqual(app.table.set("1", "连接状态"), "已连接")
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
