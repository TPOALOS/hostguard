import json
import unittest
from unittest import mock

from hostguard import diff, engine, report, scoring
from hostguard.checks import network
from hostguard.env import Env
from hostguard.model import ERROR, FAIL, PASS, REGISTRY, SKIP, WARN, WEIGHT, Outcome, check, ok

from .util import FakeRunner, Rootfs, live_env, run_check

FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SW = "/Library/Preferences/com.apple.SoftwareUpdate"
LW = "/Library/Preferences/com.apple.loginwindow"


def mac(table, **kw):
    return live_env(FakeRunner(table), platform="darwin", **kw)


class MacTests(unittest.TestCase):
    def test_filevault_sip_gatekeeper(self):
        env = mac({("fdesetup", "status"): (0, "FileVault is On.\n"), ("csrutil", "status"): (0, "System Integrity Protection status: enabled.\n"),
                   ("spctl", "--status"): (0, "assessments enabled\n")})
        for cid in ("HG-MAC-001", "HG-MAC-002", "HG-MAC-003"):
            self.assertEqual(run_check(cid, env)[0], "pass", cid)
        bad = mac({("fdesetup", "status"): (0, "FileVault is Off.\n"), ("csrutil", "status"): (0, "System Integrity Protection status: disabled.\n"),
                   ("spctl", "--status"): (0, "assessments disabled\n")})
        for cid in ("HG-MAC-001", "HG-MAC-002", "HG-MAC-003"):
            self.assertEqual(run_check(cid, bad)[0], "fail", cid)

    def test_unknown_output_and_missing_tools_are_skipped_not_failed(self):
        self.assertEqual(run_check("HG-MAC-001", mac({("fdesetup", "status"): (0, "weird text")}))[0], "skip")
        for cid in ("HG-MAC-001", "HG-MAC-002", "HG-MAC-003", "HG-MAC-004", "HG-MAC-006", "HG-MAC-009"):
            self.assertEqual(run_check(cid, mac({}))[0], "skip", cid)

    def test_firewall(self):
        on = mac({(FW, "--getglobalstate"): (0, "Firewall is enabled. (State = 1)\n"), (FW, "--getstealthmode"): (0, "Stealth mode enabled\n")})
        self.assertEqual(run_check("HG-MAC-004", on)[0], "pass")
        self.assertEqual(run_check("HG-MAC-005", on)[0], "pass")
        off = mac({(FW, "--getglobalstate"): (0, "Firewall is disabled. (State = 0)\n"), (FW, "--getstealthmode"): (0, "Stealth mode disabled\n")})
        self.assertEqual(run_check("HG-MAC-004", off)[0], "fail")
        self.assertEqual(run_check("HG-MAC-005", off)[0], "warn")

    def test_software_update_defaults(self):
        key = lambda k: ("defaults", "read", SW, k)
        self.assertEqual(run_check("HG-MAC-006", mac({key("AutomaticCheckEnabled"): (0, "1\n")}))[0], "pass")
        self.assertEqual(run_check("HG-MAC-006", mac({key("AutomaticCheckEnabled"): (0, "0\n")}))[0], "fail")
        self.assertEqual(run_check("HG-MAC-006", mac({key("AutomaticCheckEnabled"): (1, "does not exist")}))[0], "pass")   # default is on
        self.assertEqual(run_check("HG-MAC-007", mac({key("CriticalUpdateInstall"): (0, "0\n")}))[0], "fail")

    def test_guest_and_autologin(self):
        g = lambda v: mac({("defaults", "read", LW, "GuestEnabled"): v})
        self.assertEqual(run_check("HG-MAC-008", g((0, "1\n")))[0], "fail")
        self.assertEqual(run_check("HG-MAC-008", g((0, "0\n")))[0], "pass")
        self.assertEqual(run_check("HG-MAC-008", g((1, "missing")))[0], "pass")
        a = lambda v: mac({("defaults", "read", LW, "autoLoginUser"): v})
        status, ev = run_check("HG-MAC-009", a((0, "alice\n")))
        self.assertEqual((status, "alice" in ev), ("fail", True))
        self.assertEqual(run_check("HG-MAC-009", a((1, "The domain/default pair does not exist")))[0], "pass")

    def test_screen_lock(self):
        key = lambda k, v: mac({("defaults", "read", "com.apple.screensaver", k): v})
        self.assertEqual(run_check("HG-MAC-010", key("askForPassword", (0, "1\n")))[0], "pass")
        self.assertEqual(run_check("HG-MAC-010", key("askForPassword", (0, "0\n")))[0], "fail")
        self.assertEqual(run_check("HG-MAC-010", key("askForPassword", (1, "")))[0], "warn")
        self.assertEqual(run_check("HG-MAC-011", key("askForPasswordDelay", (0, "5\n")))[0], "pass")
        self.assertEqual(run_check("HG-MAC-011", key("askForPasswordDelay", (0, "300\n")))[0], "fail")

    def test_mac_checks_only_apply_on_darwin(self):
        env = Rootfs(self).env()                       # linux
        [r] = engine.run_checks(env, [REGISTRY["HG-MAC-001"]])
        self.assertEqual(r.outcome.status, SKIP)
        self.assertIn("not applicable", r.outcome.evidence)

    def test_lsof_listening_ports_on_mac(self):
        out = "p1\nn*:22\nn127.0.0.1:631\nn[::1]:80\nn*:6379\nn[::]:5900\n"
        env = mac({("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"): (0, out)})
        self.assertEqual(network.listening_ports(env), [("*", 22), ("*", 6379), ("::", 5900)])
        status, ev = run_check("HG-NET-009", env)
        self.assertEqual((status, "redis/6379" in ev, "vnc/5900" in ev), ("fail", True, True))
        self.assertEqual(run_check("HG-NET-009", mac({}))[0], "skip")


class RegistryTests(unittest.TestCase):
    def test_registry_integrity(self):
        self.assertGreaterEqual(len(REGISTRY), 70)
        import re
        for cid, c in REGISTRY.items():
            self.assertRegex(cid, r"^HG-[A-Z]{3}-\d{3}$")
            self.assertEqual(cid, c.id)
            for field in (c.title, c.why, c.fix):
                self.assertTrue(field and len(field) > 10, cid)
            self.assertIn(c.severity, ("HIGH", "MEDIUM", "LOW"))
            self.assertTrue(set(c.platforms) <= {"linux", "darwin"} and c.platforms, cid)
        self.assertEqual(len(REGISTRY), len({c.title for c in REGISTRY.values()}))      # no duplicate titles

    def test_every_category_is_used(self):
        from hostguard.model import CATEGORIES
        self.assertEqual({c.category for c in REGISTRY.values()}, set(CATEGORIES))

    def test_duplicate_ids_are_rejected(self):
        with self.assertRaises(ValueError):
            check("HG-SSH-001", "dup", "SSH", "LOW", "w", "f")(lambda env: ok())
        with self.assertRaises(ValueError):
            check("HG-ZZZ-999", "bad", "Nonsense", "LOW", "w", "f")(lambda env: ok())
        self.assertNotIn("HG-ZZZ-999", REGISTRY)

    def test_fixes_are_advice_not_automation(self):
        # hostguard never executes anything: fixes are plain text. Guard against accidental shell injection in the data.
        for c in REGISTRY.values():
            self.assertNotIn("`", c.title)
            self.assertNotIn("curl ", c.fix)
            self.assertNotIn("| sh", c.fix)
            self.assertNotIn("| bash", c.fix)


class EngineTests(unittest.TestCase):
    def test_faulty_checks_are_isolated(self):
        boom = engine.select(only=["HG-SSH-001"])[0]
        with mock.patch.object(boom, "fn", side_effect=RuntimeError("kaput")):
            [r] = engine.run_checks(Rootfs(self).env(), [boom])
        self.assertEqual(r.outcome.status, ERROR)
        self.assertIn("RuntimeError", r.outcome.evidence)
        with mock.patch.object(boom, "fn", return_value="not an outcome"):
            self.assertEqual(engine.run_checks(Rootfs(self).env(), [boom])[0].outcome.status, ERROR)

    def test_permission_denied_becomes_skip(self):
        fs = Rootfs(self).write("/etc/shadow", "x", 0o000)
        import os
        if os.geteuid() != 0:
            status, ev = run_check("HG-ACC-002", fs.env())
            self.assertEqual(status, SKIP)
            self.assertIn("root", ev)

    def test_disallowed_command_is_an_error_not_a_crash(self):
        @check("HG-TST-001", "temporary test check with a bad command", "SSH", "LOW", "why text here", "fix text here")
        def _bad(env):
            env.run(["rm", "-rf", "/tmp/x"])
            return ok()
        try:
            [r] = engine.run_checks(Rootfs(self).env(), [REGISTRY["HG-TST-001"]])
            self.assertEqual(r.outcome.status, ERROR)
        finally:
            del REGISTRY["HG-TST-001"]

    def test_select_filters(self):
        self.assertEqual([c.id for c in engine.select(only=["HG-SSH-002", "HG-SSH-001"])], ["HG-SSH-001", "HG-SSH-002"])
        self.assertNotIn("HG-SSH-001", [c.id for c in engine.select(skip_ids=["HG-SSH-001"])])
        self.assertTrue(all(c.category == "SSH" for c in engine.select(categories=["ssh"])))
        self.assertTrue(all(c.severity == "HIGH" for c in engine.select(min_severity="HIGH")))
        self.assertTrue(all(c.severity in ("HIGH", "MEDIUM") for c in engine.select(min_severity="MEDIUM")))
        with self.assertRaises(KeyError):
            engine.select(only=["HG-NOPE-001"])

    def test_full_run_on_empty_root_does_not_crash(self):
        results = engine.run_checks(Rootfs(self).env())
        self.assertEqual(len(results), len(REGISTRY))
        self.assertFalse([r for r in results if r.outcome.status == ERROR])


class ScoringTests(unittest.TestCase):
    def test_weights_and_partial_credit(self):
        self.assertEqual(scoring.score([("HIGH", PASS), ("HIGH", PASS)]), 100)
        self.assertEqual(scoring.score([("HIGH", FAIL), ("LOW", PASS)]), int(round(100 * 1 / 6)))
        self.assertEqual(scoring.score([("MEDIUM", WARN)]), 50)
        self.assertEqual(scoring.score([("HIGH", PASS), ("HIGH", FAIL)]), 50)

    def test_skipped_and_errors_are_ignored(self):
        self.assertEqual(scoring.score([("HIGH", PASS), ("HIGH", SKIP), ("HIGH", ERROR)]), 100)
        self.assertIsNone(scoring.score([("HIGH", SKIP)]))
        self.assertIsNone(scoring.score([]))

    def test_grades(self):
        self.assertEqual([scoring.grade(x) for x in (100, 90, 89, 80, 70, 60, 59, 0, None)], ["A", "A", "B", "B", "C", "D", "F", "F", "-"])

    def test_a_single_high_failure_costs_more_than_a_low(self):
        base = [("HIGH", PASS)] * 3 + [("LOW", PASS)] * 3
        self.assertLess(scoring.score(base + [("HIGH", FAIL)]), scoring.score(base + [("LOW", FAIL)]))
        self.assertEqual(WEIGHT, {"HIGH": 5, "MEDIUM": 3, "LOW": 1})


def sample_report(fs, setup=None):
    if setup:
        setup(fs)
    env = fs.env()
    return report.build_report(env, engine.run_checks(env), now=1_700_000_000)


class ReportTests(unittest.TestCase):
    def failing(self, fs):
        fs.write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication yes\n", 0o644)
        fs.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\n")
        fs.mkdir("/tmp", 0o777)

    def test_report_structure(self):
        rep = sample_report(Rootfs(self), self.failing)
        self.assertEqual(rep["generated"], "2023-11-14T22:13:20Z")
        self.assertIsInstance(rep["score"], int)
        self.assertEqual(rep["grade"], scoring.grade(rep["score"]))
        self.assertEqual(sum(rep["counts"].values()), len(rep["results"]))
        self.assertGreaterEqual(rep["failed_by_severity"]["HIGH"], 3)
        self.assertNotIn("hostname", rep["system"])
        self.assertTrue(all(c["name"] in {r["category"] for r in rep["results"]} for c in rep["categories"]))

    def test_macos_checks_are_excluded_from_linux_reports(self):
        rep = sample_report(Rootfs(self))
        self.assertFalse([r for r in rep["results"] if r["category"] == "macOS"])
        self.assertNotIn("macOS", [c["name"] for c in rep["categories"]])

    def test_hostname_is_opt_in(self):
        fs = Rootfs(self)
        env = fs.env()
        rep = report.build_report(env, engine.run_checks(env), include_hostname=True)
        self.assertIn("hostname", rep["system"])

    def test_text_output(self):
        rep = sample_report(Rootfs(self), self.failing)
        text = report.render_text(rep)
        for part in ("Score:", "Categories", "Fix first", "HG-SSH-001", "found:", "fix:", "Not assessed"):
            self.assertIn(part, text)
        self.assertNotIn("\033[", text)
        self.assertIn("\033[", report.render_text(rep, color=True))
        self.assertNotIn("Passed\n", report.render_text(rep))
        self.assertIn("Passed", report.render_text(rep, show_passed=True))
        order = [l for l in text.splitlines() if l.startswith("  [")]
        self.assertTrue(order[0].lstrip(" [").startswith("HIGH"))

    def test_json_roundtrips(self):
        rep = sample_report(Rootfs(self), self.failing)
        self.assertEqual(json.loads(report.render_json(rep))["score"], rep["score"])

    def test_markdown(self):
        md = report.render_markdown(sample_report(Rootfs(self), self.failing))
        self.assertIn("# hostguard report", md)
        self.assertIn("## Fix first", md)
        self.assertIn("`HG-SSH-001`", md)

    def test_html_is_escaped_and_script_free(self):
        fs = Rootfs(self)
        fs.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\n<script>alert(1)</script>:x:0:0::/:/bin/sh\n")
        page = report.render_html(sample_report(fs))
        self.assertNotIn("<script", page.lower())
        self.assertIn("&lt;script&gt;alert(1)", page)
        self.assertIn("default-src 'none'", page)
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertIn("Fix first", page)
        self.assertEqual(page.count("<details>"), len([c for c in sample_report(Rootfs(self))["categories"]]))

    def test_html_with_nothing_assessed(self):
        env = Env(root=Rootfs(self).path, platform="darwin", allow_commands=False)
        rep = report.build_report(env, engine.run_checks(env))
        page = report.render_html(rep)
        self.assertIn("n/a", page)
        self.assertEqual(rep["grade"] in ("-", "A", "B", "C", "D", "F"), True)


class DiffTests(unittest.TestCase):
    def test_regressions_fixes_and_score(self):
        fs = Rootfs(self)
        fs.write("/etc/ssh/sshd_config", "PermitRootLogin yes\n", 0o644)
        old = sample_report(fs)
        fs.write("/etc/ssh/sshd_config", "PermitRootLogin no\nX11Forwarding yes\nPermitEmptyPasswords yes\n", 0o644)
        new = sample_report(fs)
        d = diff.diff_reports(old, new)
        self.assertEqual({r["id"] for r in d["fixed"]}, {"HG-SSH-001"})
        self.assertEqual({r["id"] for r in d["regressions"]}, {"HG-SSH-003", "HG-SSH-005"})
        self.assertTrue(diff.regressed(d))
        text = diff.render_diff(d)
        self.assertIn("NEW FAILURE", text)
        self.assertIn("fixed", text)

    def test_identical_reports(self):
        rep = sample_report(Rootfs(self))
        d = diff.diff_reports(rep, rep)
        self.assertEqual((d["score_change"], d["regressions"], d["fixed"]), (0, [], []))
        self.assertFalse(diff.regressed(d))

    def test_improvement_is_not_a_regression(self):
        fs = Rootfs(self)
        fs.write("/etc/ssh/sshd_config", "PermitRootLogin yes\n", 0o644)
        old = sample_report(fs)
        fs.write("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o644)
        self.assertFalse(diff.regressed(diff.diff_reports(old, sample_report(fs))))


if __name__ == "__main__":
    unittest.main()
