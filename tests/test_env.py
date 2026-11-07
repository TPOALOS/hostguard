import os
import unittest

from hostguard import env as envmod
from hostguard.env import CommandNotAllowed, Env, PermissionDenied

from .util import FakeRunner, Rootfs


class PathTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def test_read_and_missing(self):
        self.fs.write("/etc/hostname", "box\n")
        env = self.fs.env()
        self.assertEqual(env.read_text("/etc/hostname"), "box\n")
        self.assertIsNone(env.read_text("/etc/nothing"))
        self.assertIsNone(env.read_text("/etc"))                     # directories are not files
        self.assertTrue(env.exists("/etc/hostname"))
        self.assertTrue(env.is_dir("/etc"))
        self.assertFalse(env.exists("/nope"))

    def test_absolute_symlinks_stay_inside_the_root(self):
        self.fs.write("/etc/real_passwd", "inside-root")
        self.fs.symlink("/etc/passwd", "/etc/real_passwd")
        self.fs.symlink("/etc/escape", "/../../../../../../etc/hosts")
        self.fs.symlink("/etc/abs_host", os.path.realpath("/etc/hosts"))
        env = self.fs.env()
        self.assertEqual(env.read_text("/etc/passwd"), "inside-root")
        self.assertIsNone(env.read_text("/etc/escape"))              # would be the host's /etc/hosts if it escaped
        self.assertIsNone(env.read_text("/etc/abs_host"))
        self.assertFalse(env.resolve("/etc/escape").startswith("/etc/hosts"))
        self.assertTrue(env.resolve("/etc/abs_host").startswith(self.fs.path))

    def test_dotdot_cannot_climb_out(self):
        self.fs.write("/etc/a", "x")
        env = self.fs.env()
        self.assertTrue(env.resolve("/../../../etc/a").startswith(self.fs.path))
        self.assertEqual(env.read_text("/etc/../../../etc/a"), "x")

    def test_symlink_loops_are_detected(self):
        self.fs.symlink("/etc/a", "/etc/b").symlink("/etc/b", "/etc/a")
        env = self.fs.env()
        self.assertIsNone(env.resolve("/etc/a"))
        self.assertIsNone(env.read_text("/etc/a"))
        self.assertFalse(env.exists("/etc/a"))

    def test_relative_symlink_and_directory_symlink(self):
        self.fs.write("/usr/lib/real/conf", "v")
        self.fs.symlink("/etc/conf", "../usr/lib/real/conf")
        self.fs.symlink("/lib", "usr/lib")
        env = self.fs.env()
        self.assertEqual(env.read_text("/etc/conf"), "v")
        self.assertEqual(env.read_text("/lib/real/conf"), "v")

    def test_stat_returns_mode_and_owner(self):
        self.fs.write("/etc/f", "", 0o640)
        mode, uid, gid = self.fs.env().stat("/etc/f")
        self.assertEqual((mode, uid), (0o640, os.getuid()))
        self.assertIsNone(self.fs.env().stat("/etc/missing"))

    def test_stat_follows_symlinks_to_report_real_permissions(self):
        self.fs.write("/etc/real", "", 0o600)
        self.fs.symlink("/etc/link", "real")
        self.assertEqual(self.fs.env().stat("/etc/link")[0], 0o600)    # not the symlink's 0777

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read everything")
    def test_unreadable_files_raise_permission_denied(self):
        self.fs.write("/etc/secret", "x", 0o000)
        with self.assertRaises(PermissionDenied):
            self.fs.env().read_text("/etc/secret")

    def test_listdir_sorted_and_bounded(self):
        for n in ("b", "a", "c"):
            self.fs.write("/d/" + n)
        env = self.fs.env()
        self.assertEqual(env.listdir("/d"), ["a", "b", "c"])
        self.assertEqual(env.listdir("/d", limit=2), ["a", "b"])
        self.assertEqual(env.listdir("/missing"), [])

    def test_read_limit(self):
        self.fs.write("/big", "a" * 5000)
        self.assertEqual(len(self.fs.env().read_text("/big", limit=100)), 100)

    def test_walk_depth_cap_and_symlinks(self):
        self.fs.write("/t/a/b/c/d/deep.txt")
        self.fs.write("/t/top.txt", "", 0o666)
        self.fs.symlink("/t/loop", "/t")
        env = self.fs.env()
        found = {p: (mode, link) for p, mode, is_dir, link in env.walk("/t", max_depth=2)}
        self.assertIn("/t/top.txt", found)
        self.assertEqual(found["/t/top.txt"][0], 0o666)
        self.assertTrue(found["/t/loop"][1])
        self.assertNotIn("/t/a/b/c/d/deep.txt", found)               # beyond max_depth
        self.assertFalse(any(p.startswith("/t/loop/") for p in found))   # symlinked dir not followed
        self.assertEqual(len(list(env.walk("/t", max_entries=2))), 2)
        self.assertEqual(list(env.walk("/missing")), [])


class CommandTests(unittest.TestCase):
    def test_allow_list_refuses_everything_else(self):
        runner = FakeRunner({("sysctl", "-a"): (0, "x")})
        env = Env(runner=runner)
        for argv in (["rm", "-rf", "/"], ["sh", "-c", "id"], ["/bin/ls"], ["sudo", "ls"], ["curl", "http://example.com"]):
            with self.assertRaises(CommandNotAllowed, msg=argv):
                env.run(argv)
        self.assertEqual(runner.calls, [])
        self.assertEqual(env.run(["sysctl", "-a"]).out, "x")

    def test_commands_can_be_disabled(self):
        runner = FakeRunner({("uname",): (0, "Linux")})
        self.assertIsNone(Env(runner=runner, allow_commands=False).run(["uname"]))
        self.assertEqual(runner.calls, [])

    def test_offline_root_never_runs_commands(self):
        fs = Rootfs(self)
        runner = FakeRunner({("uname",): (0, "Linux")})
        env = Env(root=fs.path, runner=runner)
        self.assertIsNone(env.run(["uname"]))
        self.assertEqual(runner.calls, [])
        with self.assertRaises(CommandNotAllowed):          # the allow-list still applies when disabled
            env.run(["rm", "x"])

    def test_default_runner_handles_missing_tools_and_timeouts(self):
        self.assertIsNone(envmod.default_runner(["definitely-not-a-real-tool-xyz"]))
        res = envmod.default_runner(["uname"])
        self.assertEqual(res.rc, 0)

    def test_allow_list_has_no_mutating_tools(self):
        forbidden = {"rm", "mv", "cp", "chmod", "chown", "kill", "sh", "bash", "python", "python3", "curl", "wget", "dd", "tee", "sudo"}
        self.assertFalse(envmod.ALLOWED_COMMANDS & forbidden)


if __name__ == "__main__":
    unittest.main()
