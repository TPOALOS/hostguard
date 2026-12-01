import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from hostguard import cli

from .util import Rootfs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliBase(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def run_cli(self, *argv):
        out = io.StringIO()
        with mock.patch("sys.stderr", io.StringIO()) as err:
            code = cli.main(list(argv), out=out)
        return code, out.getvalue(), err.getvalue()

    def audit(self, *extra):
        return self.run_cli("audit", "--root", self.fs.path, "--ignore-ownership", *extra)

    def weak_system(self):
        self.fs.write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication yes\n", 0o644)
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\n")
        self.fs.mkdir("/tmp", 0o777)

    def hardened_system(self):
        self.fs.write("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\nLoginGraceTime 30\nClientAliveInterval 300\n", 0o644)
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644)


class AuditTests(CliBase):
    def test_default_text_audit(self):
        self.weak_system()
        code, out, _ = self.audit("--color", "never")
        self.assertEqual(code, 0)                          # reporting alone never fails the run
        for part in ("Score:", "HG-SSH-001", "HG-ACC-001", "HG-FIL-009"):
            self.assertIn(part, out)

    def test_formats_and_output_file(self):
        self.weak_system()
        _, out, _ = self.audit("--format", "json")
        self.assertEqual(json.loads(out)["system"]["root"], self.fs.path)
        _, out, _ = self.audit("--format", "md")
        self.assertIn("# hostguard report", out)
        path = os.path.join(self.tmp, "r.html")
        code, out, _ = self.audit("--format", "html", "-o", path)
        self.assertEqual(code, 0)
        self.assertIn("report written", out)
        with open(path, encoding="utf-8") as fh:
            self.assertTrue(fh.read().startswith("<!doctype html>"))

    def test_fail_under(self):
        self.weak_system()
        code, _, err = self.audit("--fail-under", "100")
        self.assertEqual(code, 1)
        self.assertIn("below --fail-under", err)
        self.assertEqual(self.audit("--fail-under", "0")[0], 0)

    def test_fail_on_severity(self):
        self.weak_system()
        self.assertEqual(self.audit("--fail-on", "high")[0], 1)
        fs2 = Rootfs(self)
        fs2.write("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o644)
        code, _, _ = self.run_cli("audit", "--root", fs2.path, "--ignore-ownership", "--only", "HG-SSH-001", "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_selection_options(self):
        self.weak_system()
        _, out, _ = self.audit("--format", "json", "--only", "HG-SSH-001")
        self.assertEqual([r["id"] for r in json.loads(out)["results"]], ["HG-SSH-001"])
        _, out, _ = self.audit("--format", "json", "--category", "ssh", "--skip", "HG-SSH-001")
        ids = [r["id"] for r in json.loads(out)["results"]]
        self.assertNotIn("HG-SSH-001", ids)
        self.assertTrue(ids and all(i.startswith("HG-SSH") for i in ids))
        _, out, _ = self.audit("--format", "json", "--min-severity", "HIGH")
        self.assertTrue(all(r["severity"] == "HIGH" for r in json.loads(out)["results"]))

    def test_default_command_is_audit(self):
        with mock.patch.object(cli, "run_audit", return_value=0) as m:
            self.assertEqual(self.run_cli("--format", "json")[0], 0)
            self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(m.call_count, 2)

    def test_offline_root_defaults_to_linux_and_never_runs_commands(self):
        with mock.patch("hostguard.env.default_runner", side_effect=AssertionError("must not run commands")):
            code, out, _ = self.run_cli("audit", "--root", self.fs.path, "--format", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["system"]["platform"], "linux")
        self.assertFalse(data["system"]["commands_enabled"])

    def test_hostname_only_when_asked(self):
        self.assertNotIn("hostname", json.loads(self.audit("--format", "json")[1])["system"])
        self.assertIn("hostname", json.loads(self.audit("--format", "json", "--include-hostname")[1])["system"])

    def test_live_audit_without_commands_does_not_crash(self):
        code, out, _ = self.run_cli("audit", "--no-commands", "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("Score:", out)

    def test_never_modifies_the_audited_tree(self):
        self.weak_system()
        before = sorted((p, os.stat(os.path.join(self.fs.path, p.lstrip("/"))).st_mtime_ns) for p, _m, _d, _l in
                        __import__("hostguard.env", fromlist=["Env"]).Env(root=self.fs.path).walk("/", max_depth=8))
        self.audit("--format", "json")
        after = sorted((p, os.stat(os.path.join(self.fs.path, p.lstrip("/"))).st_mtime_ns) for p, _m, _d, _l in
                       __import__("hostguard.env", fromlist=["Env"]).Env(root=self.fs.path).walk("/", max_depth=8))
        self.assertEqual(before, after)


class InfoCommandTests(CliBase):
    def test_list_and_filters(self):
        _, out, _ = self.run_cli("list")
        self.assertGreaterEqual(len(out.splitlines()), 70)
        _, out, _ = self.run_cli("list", "--category", "ssh")
        self.assertTrue(all("SSH" in l for l in out.splitlines()))
        _, out, _ = self.run_cli("list", "--platform", "darwin")
        self.assertIn("HG-MAC-001", out)
        self.assertNotIn("HG-KRN-001", out)

    def test_explain(self):
        code, out, _ = self.run_cli("explain", "hg-ssh-001")
        self.assertEqual(code, 0)
        for part in ("Why it matters", "How to fix", "PermitRootLogin"):
            self.assertIn(part, out)
        self.assertEqual(self.run_cli("explain", "HG-NOPE-000")[0], 2)

    def test_diff_command(self):
        self.weak_system()
        old, new = os.path.join(self.tmp, "old.json"), os.path.join(self.tmp, "new.json")
        self.audit("--format", "json", "-o", old)
        self.assertEqual(self.run_cli("diff", old, old)[0], 0)
        self.hardened_system()
        self.audit("--format", "json", "-o", new)
        code, out, _ = self.run_cli("diff", old, new)
        self.assertEqual(code, 0)                           # things improved
        self.assertIn("fixed", out)
        code, out, _ = self.run_cli("diff", new, old)
        self.assertEqual(code, 1)                           # things got worse
        self.assertIn("NEW FAILURE", out)
        self.assertIn("score_new", self.run_cli("diff", new, old, "--format", "json")[1])


class ErrorTests(CliBase):
    def test_errors_exit_2(self):
        junk = os.path.join(self.tmp, "junk.json")
        with open(junk, "w") as fh:
            fh.write('{"hello": 1}')
        for argv in (("audit", "--only", "HG-NOPE-001"), ("audit", "--skip", "HG-NOPE-001"), ("diff", junk, junk),
                     ("diff", "/nonexistent/a.json", junk), ("audit", "--only", "HG-SSH-001", "--skip", "HG-SSH-001")):
            code, _, err = self.run_cli(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("hostguard: error", err)

    def test_missing_root_is_an_error_not_a_score(self):
        code, out, err = self.run_cli("audit", "--root", os.path.join(self.tmp, "does-not-exist"), "--no-commands")
        self.assertEqual(code, 2)
        self.assertIn("is not a directory", err)
        self.assertNotIn("Score", out)

    def test_root_without_etc_warns(self):
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        code, _, err = self.run_cli("audit", "--root", empty, "--no-commands")
        self.assertEqual(code, 0)
        self.assertIn("has no etc/ directory", err)
        self.weak_system()
        _, _, err = self.audit("--no-commands")
        self.assertNotIn("has no etc/", err)

    def test_invalid_json_names_the_file(self):
        bad = os.path.join(self.tmp, "broken.json")
        with open(bad, "w") as fh:
            fh.write("{not json")
        code, _, err = self.run_cli("diff", bad, bad)
        self.assertEqual(code, 2)
        self.assertIn("broken.json is not valid JSON", err)

    def test_module_entry_point(self):
        r = subprocess.run([sys.executable, "-m", "hostguard", "--version"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("1.1.0", r.stdout + r.stderr)
        r = subprocess.run([sys.executable, "-m", "hostguard", "list"], cwd=ROOT, capture_output=True, text=True)
        self.assertIn("HG-SSH-001", r.stdout)


if __name__ == "__main__":
    unittest.main()
