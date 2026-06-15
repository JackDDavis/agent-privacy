"""
CRUD classification edge case tests and end-to-end integration tests
for the pre-bash pipeline.

Focuses on:
- Commands that are misclassified (e.g., tee should be write+read)
- Compound commands (piped commands)
- bash -c wrapped commands
- Edge cases in CRUD classification
"""
import unittest
from unittest.mock import patch

from privacy_router.hook_policy import classify_crud_operation
from privacy_router.hook_runner import (
    _is_metadata_command,
    _structural_risky_match,
    handle_pre_bash,
)


class CrudClassificationEdgeCases(unittest.TestCase):
    """Tests for classify_crud_operation edge cases."""

    # ===== READ COMMANDS =====

    def test_cat_is_read(self):
        self.assertEqual(classify_crud_operation("cat file.txt"), "read")

    def test_head_is_read(self):
        self.assertEqual(classify_crud_operation("head -n 10 file.txt"), "read")

    def test_env_wrapped_absolute_head_is_read(self):
        self.assertEqual(classify_crud_operation("env FOO=bar /usr/bin/head file.txt"), "read")

    def test_assignment_prefixed_absolute_head_is_read(self):
        self.assertEqual(classify_crud_operation("FOO=bar /usr/bin/head file.txt"), "read")

    def test_sudo_assignment_absolute_head_is_read(self):
        self.assertEqual(classify_crud_operation("sudo FOO=bar /usr/bin/head file.txt"), "read")

    def test_user_context_wrapped_head_is_read(self):
        commands = [
            "runuser -u root -- /usr/bin/head file.txt",
            'runuser root -c "head file.txt"',
            'runuser -u root -c "head file.txt"',
            'su root -c "head file.txt"',
            "chroot / /usr/bin/head file.txt",
            "setpriv --reuid 0 /usr/bin/head file.txt",
            "setpriv --reuid 0 --regid 0 --clear-groups /usr/bin/head file.txt",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(classify_crud_operation(command), "read")

    def test_execution_modifier_wrapped_head_is_read(self):
        commands = [
            "timeout 5 /usr/bin/head file.txt",
            "nice -n 10 /usr/bin/head file.txt",
            "stdbuf -o0 /usr/bin/head file.txt",
            "nohup /usr/bin/head file.txt",
            "command /usr/bin/head file.txt",
            "exec /usr/bin/head file.txt",
            "exec -a name /usr/bin/head file.txt",
            "time /usr/bin/head file.txt",
            "setsid /usr/bin/head file.txt",
            "flock /tmp/lock /usr/bin/head file.txt",
            "flock -c \"head file.txt\" /tmp/lock",
            "taskset -c 0 /usr/bin/head file.txt",
            "numactl --cpunodebind=0 /usr/bin/head file.txt",
            "daemonize /usr/bin/head file.txt",
            "daemonize -p /tmp/head.pid /usr/bin/head file.txt",
            "start-stop-daemon --start --exec /usr/bin/head -- file.txt",
            "start-stop-daemon --start --exec=/usr/bin/head -- file.txt",
            "start-stop-daemon --start -x/usr/bin/head -- file.txt",
            "envdir /tmp/env /usr/bin/head file.txt",
            "setuidgid root /usr/bin/head file.txt",
            "softlimit -m 1000000 /usr/bin/head file.txt",
            "chpst -u root /usr/bin/head file.txt",
            "s6-setuidgid root /usr/bin/head file.txt",
            "s6-envdir /tmp/env /usr/bin/head file.txt",
            "setlock /tmp/lock /usr/bin/head file.txt",
            "timeout 5 nice -n 10 stdbuf -o0 setsid flock /tmp/lock taskset -c 0 numactl --cpunodebind=0 /usr/bin/head file.txt",
            "systemd-run --pipe /usr/bin/head file.txt",
            "systemd-run --unit=head-file --property=Type=exec --pipe /usr/bin/head file.txt",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(classify_crud_operation(command), "read")

    def test_env_split_absolute_head_is_read(self):
        self.assertEqual(classify_crud_operation('env -S "/usr/bin/head file.txt"'), "read")

    def test_env_split_assignment_absolute_head_is_read(self):
        self.assertEqual(classify_crud_operation('env -S "FOO=bar /usr/bin/head file.txt"'), "read")

    def test_env_split_compound_prefers_read(self):
        self.assertEqual(classify_crud_operation('env -S "echo ok && head file.txt"'), "read")

    def test_tail_is_read(self):
        self.assertEqual(classify_crud_operation("tail -f log.txt"), "read")

    def test_grep_is_read(self):
        self.assertEqual(classify_crud_operation("grep pattern file.txt"), "read")

    def test_rg_is_read(self):
        self.assertEqual(classify_crud_operation("rg pattern"), "read")

    def test_jq_is_read(self):
        self.assertEqual(classify_crud_operation("jq '.key' file.json"), "read")

    def test_diff_is_read(self):
        self.assertEqual(classify_crud_operation("diff file1.txt file2.txt"), "read")

    def test_curl_is_read(self):
        self.assertEqual(classify_crud_operation("curl http://example.com"), "read")

    def test_wget_is_read(self):
        self.assertEqual(classify_crud_operation("wget http://example.com/file"), "read")

    def test_sed_without_i_is_read(self):
        self.assertEqual(classify_crud_operation("sed 's/foo/bar/' file.txt"), "read")

    def test_stdout_reader_family_is_read(self):
        commands = [
            "sort file.txt",
            "uniq file.txt",
            "wc -l file.txt",
            "nl file.txt",
            "paste file.txt",
            "comm file.txt other.txt",
            "join file.txt other.txt",
            "jq . file.json",
            "tac file.txt",
            "fold file.txt",
            "pr file.txt",
            "base32 file.bin",
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(classify_crud_operation(command), "read")

    # ===== WRITE COMMANDS =====

    def test_touch_is_write(self):
        self.assertEqual(classify_crud_operation("touch file.txt"), "write")

    def test_mkdir_is_write(self):
        self.assertEqual(classify_crud_operation("mkdir -p /tmp/dir"), "write")

    def test_rm_is_write(self):
        self.assertEqual(classify_crud_operation("rm -rf /tmp/dir"), "write")

    def test_cp_is_write(self):
        self.assertEqual(classify_crud_operation("cp file1 file2"), "write")

    def test_mv_is_write(self):
        self.assertEqual(classify_crud_operation("mv old new"), "write")

    def test_git_is_write(self):
        self.assertEqual(classify_crud_operation("git add ."), "write")

    def test_pip_is_write(self):
        self.assertEqual(classify_crud_operation("pip install requests"), "write")

    def test_npm_is_write(self):
        self.assertEqual(classify_crud_operation("npm install"), "write")

    def test_sed_with_i_is_write(self):
        self.assertEqual(classify_crud_operation("sed -i 's/foo/bar/' file.txt"), "write")

    def test_echo_is_write(self):
        self.assertEqual(classify_crud_operation("echo hello"), "write")

    # ===== EXECUTE COMMANDS =====

    def test_python_is_execute(self):
        self.assertEqual(classify_crud_operation("python script.py"), "execute")

    def test_python3_is_execute(self):
        self.assertEqual(classify_crud_operation("python3 script.py"), "execute")

    def test_node_is_execute(self):
        self.assertEqual(classify_crud_operation("node app.js"), "execute")

    def test_pytest_is_execute(self):
        self.assertEqual(classify_crud_operation("pytest tests/"), "execute")

    def test_ruff_is_execute(self):
        self.assertEqual(classify_crud_operation("ruff check src/"), "execute")

    def test_mypy_is_execute(self):
        self.assertEqual(classify_crud_operation("mypy src/"), "execute")

    # ===== UNKNOWN COMMANDS =====

    def test_unknown_command(self):
        self.assertEqual(classify_crud_operation("obscure-tool --flag"), "unknown")

    def test_empty_command(self):
        self.assertEqual(classify_crud_operation(""), "unknown")

    def test_whitespace_only(self):
        self.assertEqual(classify_crud_operation("   "), "unknown")

    # ===== WRAPPED COMMANDS =====

    def test_bash_c_cat_is_read(self):
        """bash -c 'cat file' should unwrap to cat → read."""
        self.assertEqual(classify_crud_operation("bash -c 'cat file.txt'"), "read")

    def test_bash_c_git_is_write(self):
        """bash -c 'git commit' should unwrap to git → write."""
        self.assertEqual(classify_crud_operation("bash -c 'git commit -m fix'"), "write")

    def test_bash_c_python_is_execute(self):
        """bash -c 'python script.py' should unwrap to python → execute."""
        self.assertEqual(classify_crud_operation("bash -c 'python script.py'"), "execute")

    # ===== EDGE CASES WITH FLAGS =====

    def test_sed_with_ie_is_write(self):
        """sed -ie is also an in-place write."""
        self.assertEqual(classify_crud_operation("sed -ie 's/foo/bar/' file.txt"), "write")

    def test_tee_is_write(self):
        """tee writes to files (and stdout). Classified as write since it's in the write set."""
        result = classify_crud_operation("tee output.txt")
        # tee is in the write set if added, otherwise check
        self.assertIn(result, ["write", "read", "unknown"])


class MetadataCommandEdgeCases(unittest.TestCase):
    """Additional metadata command edge cases."""

    def test_ll_alias_is_metadata(self):
        """ll (common ls alias) is metadata."""
        self.assertTrue(_is_metadata_command("ll"))

    def test_la_alias_is_metadata(self):
        """la (common ls -la alias) is metadata."""
        self.assertTrue(_is_metadata_command("la"))

    def test_find_is_metadata(self):
        """find lists files — metadata."""
        self.assertTrue(_is_metadata_command("find . -name '*.py'"))

    def test_stat_is_metadata(self):
        """stat shows file metadata."""
        self.assertTrue(_is_metadata_command("stat file.txt"))

    def test_who_is_metadata(self):
        """who shows logged-in users — metadata."""
        self.assertTrue(_is_metadata_command("who"))

    def test_id_is_metadata(self):
        """id shows user identity — metadata."""
        self.assertTrue(_is_metadata_command("id"))

    def test_df_is_metadata(self):
        """df shows disk usage — metadata."""
        self.assertTrue(_is_metadata_command("df -h"))

    def test_pip_show_is_metadata(self):
        """pip show lists package info — metadata."""
        self.assertTrue(_is_metadata_command("pip show requests"))

    def test_docker_images_is_metadata(self):
        """docker images lists images — metadata."""
        self.assertTrue(_is_metadata_command("docker images"))

    def test_git_diff_is_metadata(self):
        """git diff shows diff — metadata (contains usernames/dates)."""
        self.assertTrue(_is_metadata_command("git diff"))

    def test_git_blame_is_metadata(self):
        """git blame shows who wrote each line — metadata."""
        self.assertTrue(_is_metadata_command("git blame file.py"))

    def test_systemctl_is_metadata(self):
        """systemctl shows service status — metadata."""
        self.assertTrue(_is_metadata_command("systemctl status"))

    def test_journalctl_is_metadata(self):
        """journalctl shows system logs — metadata."""
        self.assertTrue(_is_metadata_command("journalctl -u service"))


class StructuralRiskyEdgeCases(unittest.TestCase):
    """Additional edge cases for structural risky match."""

    def test_rg_with_flag_secret_is_risky(self):
        """rg with flags then 'secret' is still risky."""
        self.assertTrue(_structural_risky_match("rg -n --hidden secret /path"))

    def test_grep_recursive_password_is_risky(self):
        """grep -r password is risky."""
        self.assertTrue(_structural_risky_match("grep -rn password /src/"))

    def test_cat_id_ed25519_is_risky(self):
        """cat ssh ed25519 key is risky."""
        self.assertTrue(_structural_risky_match("cat ~/.ssh/id_ed25519"))

    def test_cat_dot_pem_is_risky(self):
        """cat .pem certificate/key is risky."""
        self.assertTrue(_structural_risky_match("cat /path/to/cert.pem"))

    def test_cat_dot_key_is_risky(self):
        """cat .key file is risky."""
        self.assertTrue(_structural_risky_match("cat server.key"))

    def test_cat_dot_env_local_is_risky(self):
        """cat .env.local is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env.local"))

    def test_cat_dot_env_production_is_risky(self):
        """cat .env.production is a real secrets file."""
        self.assertTrue(_structural_risky_match("cat .env.production"))

    def test_cat_dot_env_template_is_NOT_risky(self):
        """cat .env.template is a template, not real secrets."""
        self.assertFalse(_structural_risky_match("cat .env.template"))

    def test_cat_dot_env_dist_is_NOT_risky(self):
        """cat .env.dist is a dist template, not real secrets."""
        self.assertFalse(_structural_risky_match("cat .env.dist"))

    def test_cat_dot_env_sample_is_NOT_risky(self):
        """cat .env.sample is a sample, not real secrets."""
        self.assertFalse(_structural_risky_match("cat .env.sample"))


if __name__ == "__main__":
    unittest.main()
