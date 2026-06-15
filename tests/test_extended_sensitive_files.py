"""
Tests for extended sensitive file detection: common readers + /etc/shadow.

These extend the structural risky match to cover commands beyond cat that
can read sensitive files.
"""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from privacy_router.hook_runner import _structural_risky_match, handle_pre_bash


class DiffSensitiveFileTests(unittest.TestCase):
    """Tests for diff with sensitive files."""

    def test_diff_env_is_risky(self):
        self.assertTrue(_structural_risky_match("diff .env .env.backup"))

    def test_diff_env_local_is_risky(self):
        self.assertTrue(_structural_risky_match("diff .env.local .env.production"))

    def test_diff_env_example_vs_template_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("diff .env.example .env.template"))

    def test_diff_normal_files_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("diff old.txt new.txt"))

    def test_diff_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("diff old.pem new.pem"))

    def test_diff_ssh_key_is_risky(self):
        self.assertTrue(_structural_risky_match("diff ~/.ssh/id_rsa backup_key"))


class LessMoreSensitiveFileTests(unittest.TestCase):
    """Tests for less/more with sensitive files."""

    def test_less_env_is_risky(self):
        self.assertTrue(_structural_risky_match("less .env"))

    def test_more_env_production_is_risky(self):
        self.assertTrue(_structural_risky_match("more .env.production"))

    def test_less_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("less cert.pem"))

    def test_less_readme_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("less README.md"))

    def test_more_log_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("more app.log"))


class AwkSensitiveFileTests(unittest.TestCase):
    """Tests for awk with sensitive files."""

    def test_awk_env_is_risky(self):
        self.assertTrue(_structural_risky_match("awk '{print}' .env"))

    def test_awk_pem_is_risky(self):
        self.assertTrue(_structural_risky_match("awk '{print $1}' server.pem"))

    def test_awk_normal_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("awk '{print $1}' data.csv"))


class SensitiveReadCommandSetTests(unittest.TestCase):
    """Every read command that can dump sensitive files should be guarded."""

    def test_common_readers_env_are_risky(self):
        commands = [
            "head .env",
            "tail .env",
            "/usr/bin/head .env",
            "FOO=bar /usr/bin/head .env",
            "sudo FOO=bar /usr/bin/head .env",
            "runuser -u root -- /usr/bin/head .env",
            "runuser root -c \"head .env\"",
            "runuser -u root -c \"head .env\"",
            "su root -c \"head .env\"",
            "chroot / /usr/bin/head .env",
            "setpriv --reuid 0 /usr/bin/head .env",
            "setpriv --reuid 0 --regid 0 --clear-groups /usr/bin/head .env",
            "timeout 5 /usr/bin/head .env",
            "nice -n 10 /usr/bin/head .env",
            "stdbuf -o0 /usr/bin/head .env",
            "nohup /usr/bin/head .env",
            "command /usr/bin/head .env",
            "exec /usr/bin/head .env",
            "exec -a name /usr/bin/head .env",
            "time /usr/bin/head .env",
            "setsid /usr/bin/head .env",
            "flock /tmp/lock /usr/bin/head .env",
            "flock -c \"head .env\" /tmp/lock",
            "taskset -c 0 /usr/bin/head .env",
            "numactl --cpunodebind=0 /usr/bin/head .env",
            "daemonize /usr/bin/head .env",
            "daemonize -p /tmp/head.pid /usr/bin/head .env",
            "start-stop-daemon --start --exec /usr/bin/head -- .env",
            "start-stop-daemon --start --exec=/usr/bin/head -- .env",
            "start-stop-daemon --start -x/usr/bin/head -- .env",
            "envdir /tmp/env /usr/bin/head .env",
            "setuidgid root /usr/bin/head .env",
            "softlimit -m 1000000 /usr/bin/head .env",
            "chpst -u root /usr/bin/head .env",
            "s6-setuidgid root /usr/bin/head .env",
            "s6-envdir /tmp/env /usr/bin/head .env",
            "setlock /tmp/lock /usr/bin/head .env",
            "timeout 5 nice -n 10 stdbuf -o0 setsid flock /tmp/lock taskset -c 0 numactl --cpunodebind=0 /usr/bin/head .env",
            "systemd-run --pipe /usr/bin/head .env",
            "systemd-run --unit=head-env --property=Type=exec --pipe /usr/bin/head .env",
            "env FOO=bar /usr/bin/head .env",
            "env -S \"/usr/bin/head .env\"",
            "env -S/usr/bin/head .env",
            "env --split-string=\"/usr/bin/head .env\"",
            "env -S \"FOO=bar /usr/bin/head .env\"",
            "env -S \"echo ok && head .env\"",
            "sed -n p .env",
            "sed -e p .env",
            "grep . .env",
            "grep -etoken .env",
            "grep --regexp=token .env",
            "rg . .env",
            "rg -etoken .env",
            "rg --regexp=token .env",
            "cut -d= -f1 .env",
            "sort .env",
            "uniq .env",
            "wc -l .env",
            "nl .env",
            "paste .env",
            "comm .env other",
            "join .env other",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(_structural_risky_match(command))

    def test_common_readers_key_files_are_risky(self):
        commands = [
            "strings private.key",
            "xxd private.key",
            "base64 .env",
            "base32 .env",
            "od -c .env",
            "hexdump -C private.key",
            "jq . .env",
            "tac .env",
            "fold .env",
            "pr .env",
            "openssl rsa -in private.key -text -noout",
            "xargs -a .env cat",
            "xargs --arg-file=.env cat",
            "tar -cf - .env",
            "zip - .env",
            "gzip -c .env",
            "sudo --preserve-env=FOO FOO=bar /usr/bin/gzip -c .env",
            "/usr/bin/env FOO=bar /usr/bin/gzip -c .env",
            "/usr/bin/env -S \"/usr/bin/gzip -c .env\"",
            "bzip2 -c .env",
            "xz -c .env",
            "zstd -c .env",
            "cp .env /dev/stdout",
            "cp .env /dev/fd/1",
            "install -m 600 .env /dev/stdout",
            "rsync .env /dev/stdout",
            "dd if=.env bs=1 count=20",
            "dd if=.env of=/dev/fd/1 bs=1 count=20",
            "cp .env /proc/self/fd/2",
            "dd if=.env of=/dev/stderr bs=1 count=20",
            "cp .env /proc/123/fd/1",
            "cp .env /proc/$$/fd/1",
            "cp .env /proc/${PPID}/fd/1",
            "install -m 600 .env /proc/thread-self/fd/2",
            "rsync .env /proc/$PPID/fd/2",
            "dd if=.env of=/proc/123/fd/2 bs=1 count=20",
            "cp .env >(cat)",
            "install -m 600 .env >(cat)",
            "rsync .env >(cat)",
            "dd if=.env of=>(cat) bs=1 count=20",
            "cp .env >(base64)",
            "head cert.pem",
            "tail app.secret",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(_structural_risky_match(command))

    def test_template_and_public_key_reads_are_not_risky(self):
        commands = [
            "head .env.example",
            "tail .env.local.example",
            "sed -n p .env.template",
            "grep . .env.sample",
            "rg . .env.dist",
            "xxd ~/.ssh/id_rsa.pub",
            "base64 .env.example",
            "base32 .env.example",
            "hexdump -C ~/.ssh/id_rsa.pub",
            "jq . .env.example",
            "tac .env.example",
            "fold .env.example",
            "pr .env.example",
            "openssl version",
            "tar -cf archive.tar .env",
            "zip archive.zip .env",
            "gzip .env",
            "cp .env backup.env",
            "install -m 600 .env backup.env",
            "rsync .env backup.env",
            "dd if=.env of=backup.env bs=1 count=20",
            "cp .env /proc/123/fd/3",
            "cp .env /proc/123/fd/10",
            "dd if=.env of=/proc/123/fd/3 bs=1 count=20",
            "command -v head",
            "taskset -p 0 1234",
            "numactl --show",
            "systemd-run --help",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertFalse(_structural_risky_match(command))

    def test_grep_and_rg_env_pattern_in_normal_paths_is_not_risky(self):
        commands = [
            "grep .env README.md",
            "rg .env src/",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertFalse(_structural_risky_match(command))

    def test_sensitive_glob_filters_are_risky(self):
        commands = [
            "rg --glob .env TODO .",
            "rg --glob=.env TODO .",
            "grep --include=.env TODO .",
            "grep --include .env TODO .",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(_structural_risky_match(command))

    def test_normal_glob_filters_are_not_risky(self):
        commands = [
            "rg --glob '*.py' TODO .",
            "grep --include '*.py' TODO .",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertFalse(_structural_risky_match(command))

    def test_sed_in_place_edit_is_not_pre_bash_risky(self):
        self.assertFalse(_structural_risky_match("sed -i -e s/a/b/ .env"))
        result = handle_pre_bash({"tool_input": {"command": "sed -i -e s/a/b/ .env"}})
        self.assertEqual(result, {})

    def test_command_substitution_readers_are_risky(self):
        self.assertTrue(_structural_risky_match("echo $(head .env)"))
        self.assertTrue(_structural_risky_match("printf '%s' `strings private.key`"))
        self.assertTrue(_structural_risky_match("echo $(base64 .env)"))
        self.assertTrue(_structural_risky_match("printf '%s' \"$(jq . .env)\""))
        self.assertTrue(_structural_risky_match("echo `tac .env`"))
        self.assertTrue(_structural_risky_match("echo $(tar -cf - .env)"))
        self.assertTrue(_structural_risky_match("echo $(gzip -c .env)"))

    def test_process_substitution_readers_are_risky(self):
        commands = [
            "paste <(head .env)",
            "comm <(sort .env) <(echo x)",
            "diff <(sort .env) <(sort .env.example)",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(_structural_risky_match(command))


class EtcShadowPasswdTests(unittest.TestCase):
    """Tests for /etc/shadow and /etc/passwd detection."""

    def test_cat_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("cat /etc/shadow"))

    def test_head_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("head /etc/shadow"))

    def test_tail_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("tail /etc/shadow"))

    def test_awk_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("awk -F: '{print $1}' /etc/shadow"))

    def test_grep_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("grep root /etc/passwd"))

    def test_rg_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("rg root /etc/passwd"))

    def test_sed_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("sed -n '1,5p' /etc/shadow"))

    def test_diff_etc_shadow_is_risky(self):
        self.assertTrue(_structural_risky_match("diff /etc/shadow /etc/shadow.bak"))

    def test_less_etc_passwd_is_risky(self):
        self.assertTrue(_structural_risky_match("less /etc/passwd"))

    def test_cat_etc_hostname_is_NOT_risky(self):
        """Other /etc files are not sensitive."""
        self.assertFalse(_structural_risky_match("cat /etc/hostname"))

    def test_cat_etc_resolv_conf_is_NOT_risky(self):
        self.assertFalse(_structural_risky_match("cat /etc/resolv.conf"))


class PreBashExtendedIntegration(unittest.TestCase):
    """Integration tests for new structural patterns through handle_pre_bash."""

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_diff_env_intercepted(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "diff .env .env.backup"}})
        self.assertEqual(result["decision"], "block")

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    def test_awk_etc_shadow_intercepted(self, _cfg, _audit):
        result = handle_pre_bash({"tool_input": {"command": "awk -F: '{print}' /etc/shadow"}})
        self.assertEqual(result["decision"], "block")

    @patch("privacy_router.hook_runner.audit_decision")
    @patch("privacy_router.hook_runner.load_local_agent_config")
    @patch("privacy_router.hook_runner.scan_text")
    def test_diff_normal_not_intercepted(self, _scan, _cfg, _audit):
        _scan.return_value = _make_clean_scan()
        result = handle_pre_bash({"tool_input": {"command": "diff file1.txt file2.txt"}})
        self.assertEqual(result, {})


class InstalledAgentPreBashHookTests(unittest.TestCase):
    """Smoke-test installed agent adapter paths, not just internals."""

    def test_installed_pre_bash_hooks_block_sensitive_reader_with_host_contracts(self):
        hook_root = Path(__file__).resolve().parents[1]
        hooks = {
            "codex": Path.home() / ".codex" / "hooks" / "pii_pre_bash_hook.py",
            "claude": Path.home() / ".claude" / "hooks" / "pii_pre_bash_hook.py",
            "copilot": Path.home() / ".copilot" / "hooks" / "pii_pre_bash_hook.py",
        }
        env = os.environ.copy()
        env["PRIVACY_FILTER_REPO"] = str(hook_root)
        for agent, hook in hooks.items():
            with self.subTest(agent=agent, hook=hook):
                proc = subprocess.run(
                    [str(hook)],
                    input=json.dumps({"tool_input": {"command": "head .env"}, "toolName": "Bash", "tool_name": "Bash"}),
                    text=True,
                    capture_output=True,
                    check=False,
                    env=env,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = json.loads(proc.stdout)
                if agent == "copilot":
                    self.assertEqual(result["permissionDecision"], "deny")
                    self.assertIn("PII GUARD", result["permissionDecisionReason"])
                else:
                    self.assertEqual(result["decision"], "block")
                    self.assertIn("PII GUARD", result["reason"])

    def test_installed_post_bash_hooks_run_directly(self):
        hook_root = Path(__file__).resolve().parents[1]
        hooks = [
            hook_root / ".codex" / "hooks" / "pii_post_bash_hook.py",
            hook_root / ".copilot" / "hooks" / "pii_post_bash_hook.py",
            hook_root / ".claude" / "hooks" / "pii_post_bash_hook.py",
        ]
        payload = {
            "tool_name": "Bash",
            "toolName": "Bash",
            "tool_input": {"command": "echo ok"},
            "tool_response": {"stdout": "ok\n", "stderr": ""},
            "toolResult": {"textResultForLlm": "ok\n"},
        }
        for hook in hooks:
            with self.subTest(hook=hook):
                proc = subprocess.run(
                    [str(hook)],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, "")


def _make_clean_scan():
    from privacy_router.hook_policy import FilterScanResult
    return FilterScanResult(
        original="sample", redacted="sample",
        spans=[], changed=False,
        safe_path_ranges=[], url_replacements=[],
    )


if __name__ == "__main__":
    unittest.main()
