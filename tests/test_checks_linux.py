import os
import unittest

from hostguard.checks import network
from hostguard.checks.ssh import load_sshd
from hostguard.model import REGISTRY

from .util import Rootfs, run_check

GOOD_SSHD = """PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
LogLevel VERBOSE
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
"""


class SshParserTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def settings(self, text, **files):
        self.fs.write("/etc/ssh/sshd_config", text)
        for path, body in files.items():
            self.fs.write(path.replace("__", "/"), body)
        return load_sshd(self.fs.env())

    def test_first_value_wins_and_case_insensitive(self):
        s = self.settings("PermitRootLogin no\npermitrootlogin yes\n")
        self.assertEqual(s["permitrootlogin"], "no")

    def test_equals_quotes_and_comments(self):
        s = self.settings('# c\nPort=2222\nBanner "/etc/issue"\n\n   LogLevel   DEBUG  \n')
        self.assertEqual((s["port"], s["banner"], s["loglevel"]), ("2222", "/etc/issue", "DEBUG"))

    def test_trailing_comments(self):
        s = self.settings('PermitRootLogin yes # legacy\nBanner "/etc/issue #1"  # note\nAuthorizedKeysFile /keys/a#b\n')
        self.assertEqual(s["permitrootlogin"], "yes")
        self.assertEqual(s["banner"], "/etc/issue #1")
        self.assertEqual(s["authorizedkeysfile"], "/keys/a#b")

    def test_match_blocks_are_not_evaluated(self):
        s = self.settings("PermitRootLogin no\nMatch User backup\n  PermitRootLogin yes\n  X11Forwarding yes\n")
        self.assertEqual(s["permitrootlogin"], "no")
        self.assertNotIn("x11forwarding", s)

    def test_include_files_in_order(self):
        self.fs.write("/etc/ssh/sshd_config.d/10-hardening.conf", "PasswordAuthentication no\n")
        self.fs.write("/etc/ssh/sshd_config.d/20-other.conf", "PasswordAuthentication yes\nX11Forwarding yes\n")
        s = self.settings("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n")
        self.assertEqual(s["passwordauthentication"], "no")
        self.assertEqual(s["x11forwarding"], "yes")

    def test_relative_include_and_depth_limit(self):
        self.fs.write("/etc/ssh/extra.conf", "MaxAuthTries 2\n")
        self.assertEqual(self.settings("Include extra.conf\n")["maxauthtries"], "2")
        self.fs.write("/etc/ssh/loop.conf", "Include loop.conf\nLoginGraceTime 9\n")
        self.assertEqual(self.settings("Include loop.conf\n")["logingracetime"], "9")      # recursion is bounded

    def test_missing_config(self):
        self.assertIsNone(load_sshd(self.fs.env()))


class SshCheckTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def status(self, cid, text=None):
        if text is not None:
            self.fs.write("/etc/ssh/sshd_config", text, 0o644)
        return run_check(cid, self.fs.env())

    def test_trailing_comment_does_not_hide_a_dangerous_value(self):
        self.assertEqual(self.status("HG-SSH-001", "PermitRootLogin yes # legacy\n"), ("fail", "PermitRootLogin yes"))
        self.assertEqual(self.status("HG-SSH-003", "PermitEmptyPasswords yes # x\n")[0], "fail")
        self.assertEqual(self.status("HG-SSH-002", "PasswordAuthentication no # keys only\n")[0], "pass")

    def test_failure_from_a_drop_in_names_that_file(self):
        self.fs.write("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
        status, evidence = self.status("HG-SSH-002", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n")
        self.assertEqual(status, "fail")
        self.assertIn("/etc/ssh/sshd_config.d/50-cloud-init.conf", evidence)

    def test_failure_from_the_main_file_has_no_origin_note(self):
        status, evidence = self.status("HG-SSH-002", "PasswordAuthentication yes\n")
        self.assertEqual((status, evidence), ("fail", "PasswordAuthentication yes"))

    def test_passing_value_from_a_drop_in_is_unchanged(self):
        self.fs.write("/etc/ssh/sshd_config.d/10-hardening.conf", "PasswordAuthentication no\n")
        status, evidence = self.status("HG-SSH-002", "Include /etc/ssh/sshd_config.d/*.conf\n")
        self.assertEqual((status, evidence), ("pass", "PasswordAuthentication no"))

    def test_everything_is_skipped_without_sshd(self):
        for cid in [c for c in REGISTRY if c.startswith("HG-SSH-")]:
            self.assertEqual(self.status(cid)[0], "skip", cid)

    def test_good_config_passes_every_ssh_setting_check(self):
        self.fs.write("/etc/ssh/sshd_config", GOOD_SSHD)
        for cid in ["HG-SSH-%03d" % i for i in range(1, 14)]:
            self.assertEqual(run_check(cid, self.fs.env())[0], "pass", cid)

    def test_failing_settings(self):
        cases = {
            "HG-SSH-001": "PermitRootLogin yes\n", "HG-SSH-002": "PasswordAuthentication yes\n", "HG-SSH-003": "PermitEmptyPasswords yes\n",
            "HG-SSH-004": "Protocol 2,1\n", "HG-SSH-005": "X11Forwarding yes\n", "HG-SSH-006": "MaxAuthTries 10\n",
            "HG-SSH-007": "LoginGraceTime 2m\n", "HG-SSH-008": "PermitUserEnvironment yes\n",
            "HG-SSH-009": "Ciphers aes128-ctr,3des-cbc\n", "HG-SSH-011": "IgnoreRhosts no\n", "HG-SSH-012": "LogLevel QUIET\n",
            "HG-SSH-013": "GatewayPorts yes\n",
        }
        for cid, text in cases.items():
            self.assertEqual(self.status(cid, text)[0], "fail", cid)

    def test_unset_defaults_that_are_insecure(self):
        self.fs.write("/etc/ssh/sshd_config", "# empty\n")
        env = self.fs.env()
        for cid in ("HG-SSH-002", "HG-SSH-006", "HG-SSH-007"):
            self.assertEqual(run_check(cid, env)[0], "fail", cid)
        self.assertEqual(run_check("HG-SSH-001", env)[0], "pass")             # default prohibit-password is fine
        self.assertEqual(run_check("HG-SSH-010", env)[0], "warn")

    def test_weak_algorithm_removal_syntax_is_not_flagged(self):
        self.assertEqual(self.status("HG-SSH-009", "Ciphers -3des-cbc\n")[0], "pass")
        self.assertEqual(self.status("HG-SSH-009", "MACs +hmac-sha1-96\n")[0], "fail")

    def test_config_permissions_and_host_keys(self):
        self.fs.write("/etc/ssh/sshd_config", GOOD_SSHD, 0o666)
        self.assertEqual(run_check("HG-SSH-014", self.fs.env())[0], "fail")
        os.chmod(self.fs.real("/etc/ssh/sshd_config"), 0o644)
        self.assertEqual(run_check("HG-SSH-014", self.fs.env())[0], "pass")
        self.assertEqual(run_check("HG-SSH-015", self.fs.env())[0], "skip")
        self.fs.write("/etc/ssh/ssh_host_ed25519_key", "k", 0o644)
        self.assertEqual(run_check("HG-SSH-015", self.fs.env())[0], "fail")
        os.chmod(self.fs.real("/etc/ssh/ssh_host_ed25519_key"), 0o600)
        self.assertEqual(run_check("HG-SSH-015", self.fs.env())[0], "pass")

    def test_owner_check_honours_ignore_ownership(self):
        self.fs.write("/etc/passwd", "root:x:0:0:r:/root:/bin/sh\n", 0o644)
        strict = self.fs.env(ignore_ownership=False)
        status = run_check("HG-FIL-001", strict)
        self.assertEqual(status[0], "pass" if os.getuid() == 0 else "fail")
        self.assertEqual(run_check("HG-FIL-001", self.fs.env())[0], "pass")


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def run_one(self, cid):
        return run_check(cid, self.fs.env())

    def test_uid_zero(self):
        self.assertEqual(self.run_one("HG-ACC-001")[0], "skip")
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n")
        self.assertEqual(self.run_one("HG-ACC-001")[0], "pass")
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\n")
        status, ev = self.run_one("HG-ACC-001")
        self.assertEqual(status, "fail")
        self.assertIn("backdoor", ev)

    def test_empty_passwords(self):
        self.fs.write("/etc/shadow", "root:$6$abc:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n", 0o640)
        status, ev = self.run_one("HG-ACC-002")
        self.assertEqual((status, "guest" in ev), ("fail", True))
        self.fs.write("/etc/shadow", "root:*:19000:0:99999:7:::\nsvc:!:19000::::::\n", 0o640)
        self.assertEqual(self.run_one("HG-ACC-002")[0], "pass")

    def test_system_account_shells(self):
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nsync:x:4:65534::/bin:/bin/sync\n"
                                     "alice:x:1000:1000::/home/alice:/bin/bash\n")
        self.assertEqual(self.run_one("HG-ACC-003")[0], "pass")
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nsvc:x:998:998::/var/svc:/bin/bash\n")
        status, ev = self.run_one("HG-ACC-003")
        self.assertEqual((status, "svc" in ev), ("fail", True))

    def test_login_defs_checks(self):
        self.assertEqual(self.run_one("HG-ACC-004")[0], "skip")
        self.fs.write("/etc/login.defs", "PASS_MAX_DAYS 99999\nUMASK 022\n")
        self.assertEqual(self.run_one("HG-ACC-004")[0], "fail")
        self.assertEqual(self.run_one("HG-ACC-006")[0], "pass")
        self.fs.write("/etc/login.defs", "PASS_MAX_DAYS 90\nUMASK 002\nPASS_MIN_LEN 5\n")
        self.assertEqual(self.run_one("HG-ACC-004")[0], "pass")
        self.assertEqual(self.run_one("HG-ACC-006")[0], "fail")
        self.assertEqual(self.run_one("HG-ACC-005")[0], "fail")
        self.fs.write("/etc/security/pwquality.conf", "# c\nminlen = 12\n")
        self.assertEqual(self.run_one("HG-ACC-005")[0], "pass")
        self.fs.write("/etc/login.defs", "# nothing\n")
        self.assertEqual(self.run_one("HG-ACC-004")[0], "warn")
        self.assertEqual(self.run_one("HG-ACC-006")[0], "warn")

    def test_sudoers(self):
        self.assertEqual(self.run_one("HG-ACC-007")[0], "skip")
        self.fs.write("/etc/sudoers", "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n# bob ALL=(ALL) NOPASSWD: ALL\n", 0o440)
        self.assertEqual(self.run_one("HG-ACC-007")[0], "pass")
        self.fs.write("/etc/sudoers.d/ci", "deploy ALL=(ALL) NOPASSWD: ALL\n", 0o440)
        status, ev = self.run_one("HG-ACC-007")
        self.assertEqual((status, "deploy" in ev), ("fail", True))

    def test_duplicates(self):
        self.fs.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\na:x:1000:1000::/h:/bin/sh\nb:x:1000:1000::/h:/bin/sh\na:x:1001:1001::/h:/bin/sh\n")
        status, ev = self.run_one("HG-ACC-008")
        self.assertEqual(status, "fail")
        self.assertIn("uid 1000", ev)
        self.assertIn("a", ev)

    def test_rhosts_and_hosts_equiv(self):
        self.assertEqual(self.run_one("HG-ACC-009")[0], "pass")
        self.fs.write("/etc/hosts.equiv", "# nothing\n")
        self.assertEqual(self.run_one("HG-ACC-009")[0], "pass")
        self.fs.write("/home/alice/.rhosts", "+ +\n")
        status, ev = self.run_one("HG-ACC-009")
        self.assertEqual((status, ".rhosts" in ev), ("fail", True))
        self.fs.write("/etc/hosts.equiv", "trusted.example\n")
        self.assertIn("hosts.equiv", self.run_one("HG-ACC-009")[1])


class FileTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def test_permission_checks(self):
        cases = [("HG-FIL-001", "/etc/passwd", 0o644, 0o666), ("HG-FIL-002", "/etc/shadow", 0o640, 0o644), ("HG-FIL-003", "/etc/group", 0o644, 0o664),
                 ("HG-FIL-004", "/etc/gshadow", 0o640, 0o644), ("HG-FIL-005", "/etc/sudoers", 0o440, 0o644), ("HG-FIL-006", "/etc/crontab", 0o600, 0o644),
                 ("HG-FIL-007", "/boot/grub/grub.cfg", 0o600, 0o644)]
        for cid, path, good, bad in cases:
            self.assertEqual(run_check(cid, self.fs.env())[0], "skip", cid)
            self.fs.write(path, "x", good)
            self.assertEqual(run_check(cid, self.fs.env())[0], "pass", cid)
            os.chmod(self.fs.real(path), bad)
            status, ev = run_check(cid, self.fs.env())
            self.assertEqual(status, "fail", cid)
            self.assertIn(path, ev)
            os.chmod(self.fs.real(path), good & 0o400 and good or good)

    def test_stricter_modes_are_fine(self):
        self.fs.write("/etc/shadow", "x", 0o600)
        self.assertEqual(run_check("HG-FIL-002", self.fs.env())[0], "pass")
        self.fs.write("/etc/passwd", "x", 0o4644)                       # setuid bit is "more permissive"
        self.assertEqual(run_check("HG-FIL-001", self.fs.env())[0], "fail")

    def test_world_writable_in_etc(self):
        self.fs.write("/etc/ok.conf", "", 0o644).write("/etc/app/conf.d/x.conf", "", 0o644)
        self.assertEqual(run_check("HG-FIL-008", self.fs.env())[0], "pass")
        self.fs.write("/etc/app/conf.d/bad.conf", "", 0o666)
        self.fs.symlink("/etc/link", "/etc/ok.conf")                    # symlinks are always 0777 and are ignored
        status, ev = run_check("HG-FIL-008", self.fs.env())
        self.assertEqual(status, "fail")
        self.assertIn("/etc/app/conf.d/bad.conf", ev)
        self.assertNotIn("/etc/link", ev)

    def test_sticky_bit(self):
        self.assertEqual(run_check("HG-FIL-009", self.fs.env())[0], "skip")
        self.fs.mkdir("/tmp", 0o1777).mkdir("/var/tmp", 0o1777)
        self.assertEqual(run_check("HG-FIL-009", self.fs.env())[0], "pass")
        os.chmod(self.fs.real("/var/tmp"), 0o777)
        status, ev = run_check("HG-FIL-009", self.fs.env())
        self.assertEqual((status, "/var/tmp" in ev), ("fail", True))
        os.chmod(self.fs.real("/var/tmp"), 0o755)                       # not world-writable at all: fine
        self.assertEqual(run_check("HG-FIL-009", self.fs.env())[0], "pass")

    def test_path_safety(self):
        self.fs.mkdir("/usr/bin", 0o755).mkdir("/opt/shared", 0o777)
        self.assertEqual(run_check("HG-FIL-010", self.fs.env(environ={"PATH": "/usr/bin:/missing"}))[0], "pass")
        for bad in ("/usr/bin:/opt/shared", "/usr/bin::/bin", "/usr/bin:.", "relative/bin:/usr/bin"):
            status, _ = run_check("HG-FIL-010", self.fs.env(environ={"PATH": bad}))
            self.assertEqual(status, "fail", bad)

    def test_home_directories(self):
        self.assertEqual(run_check("HG-FIL-011", self.fs.env())[0], "skip")
        self.fs.mkdir("/home/alice", 0o750).mkdir("/home/carol", 0o700)
        self.assertEqual(run_check("HG-FIL-011", self.fs.env())[0], "pass")
        self.fs.mkdir("/home/bob", 0o755)                                              # readable/searchable by everyone: too open
        status, ev = run_check("HG-FIL-011", self.fs.env())
        self.assertEqual((status, "bob" in ev, "alice" in ev), ("fail", True, False))

    def test_home_directories_open_to_others_fail(self):
        self.fs.mkdir("/home/alice", 0o750).mkdir("/home/eve", 0o757)
        status, ev = run_check("HG-FIL-011", self.fs.env())
        self.assertEqual((status, "eve" in ev), ("fail", True))

    def test_user_ssh_keys(self):
        self.assertEqual(run_check("HG-FIL-012", self.fs.env())[0], "skip")
        self.fs.write("/home/alice/.ssh/id_ed25519", "k", 0o600).write("/home/alice/.ssh/id_ed25519.pub", "p", 0o644)
        self.assertEqual(run_check("HG-FIL-012", self.fs.env())[0], "pass")
        self.fs.write("/root/.ssh/id_rsa", "k", 0o644)
        status, ev = run_check("HG-FIL-012", self.fs.env())
        self.assertEqual((status, "/root/.ssh/id_rsa" in ev), ("fail", True))


class SysctlTests(unittest.TestCase):
    CASES = {  # id -> (proc file, passing value, failing value)
        "HG-NET-001": ("net/ipv4/conf/all/accept_redirects", 0, 1), "HG-NET-002": ("net/ipv4/conf/all/send_redirects", 0, 1),
        "HG-NET-003": ("net/ipv4/conf/all/accept_source_route", 0, 1), "HG-NET-004": ("net/ipv4/tcp_syncookies", 1, 0),
        "HG-NET-005": ("net/ipv4/conf/all/rp_filter", 1, 0), "HG-NET-006": ("net/ipv4/icmp_echo_ignore_broadcasts", 1, 0),
        "HG-NET-007": ("net/ipv4/conf/all/log_martians", 1, 0), "HG-NET-008": ("net/ipv4/ip_forward", 0, 1),
        "HG-KRN-001": ("kernel/randomize_va_space", 2, 0), "HG-KRN-002": ("kernel/kptr_restrict", 1, 0), "HG-KRN-003": ("kernel/dmesg_restrict", 1, 0),
        "HG-KRN-004": ("kernel/yama/ptrace_scope", 1, 0), "HG-KRN-005": ("fs/protected_hardlinks", 1, 0), "HG-KRN-006": ("fs/protected_symlinks", 1, 0),
        "HG-KRN-007": ("fs/suid_dumpable", 0, 2), "HG-KRN-008": ("kernel/unprivileged_bpf_disabled", 1, 0), "HG-KRN-009": ("kernel/sysrq", 0, 1),
    }

    def test_every_sysctl_check(self):
        fs = Rootfs(self)
        for cid, (path, good, bad) in self.CASES.items():
            self.assertEqual(run_check(cid, fs.env())[0], "skip", cid)
            fs.write("/proc/sys/" + path, "%d\n" % good)
            self.assertEqual(run_check(cid, fs.env())[0], "pass", cid)
            fs.write("/proc/sys/" + path, "%d\n" % bad)
            status, ev = run_check(cid, fs.env())
            self.assertEqual(status, "fail", cid)
            self.assertIn("%d" % bad, ev)

    def test_garbage_values_are_skipped(self):
        fs = Rootfs(self).write("/proc/sys/kernel/randomize_va_space", "not a number\n")
        self.assertEqual(run_check("HG-KRN-001", fs.env())[0], "skip")

    def test_boot_options(self):
        fs = Rootfs(self)
        self.assertEqual(run_check("HG-KRN-010", fs.env())[0], "skip")
        fs.write("/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 quiet\n")
        self.assertEqual(run_check("HG-KRN-010", fs.env())[0], "pass")
        fs.write("/proc/cmdline", "root=/dev/sda1 mitigations=off nopti\n")
        status, ev = run_check("HG-KRN-010", fs.env())
        self.assertEqual((status, "mitigations=off" in ev, "nopti" in ev), ("fail", True, True))


TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def tcp_line(n, local, state="0A"):
    return "   %d: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n" % (n, local, state, 1000 + n)


class ListeningPortTests(unittest.TestCase):
    def test_parsing_and_loopback_filtering(self):
        fs = Rootfs(self)
        fs.write("/proc/net/tcp", TCP_HEADER + tcp_line(0, "00000000:0017") + tcp_line(1, "0100007F:0CEA") + tcp_line(2, "0100A8C0:0016")
                 + tcp_line(3, "00000000:0050", state="01"))
        fs.write("/proc/net/tcp6", TCP_HEADER + tcp_line(0, "00000000000000000000000000000000:1F90")
                 + tcp_line(1, "00000000000000000000000001000000:0050"))
        self.assertEqual(network.listening_ports(fs.env()), [("0.0.0.0", 23), ("192.168.0.1", 22), ("::", 8080)])

    def test_unavailable(self):
        self.assertIsNone(network.listening_ports(Rootfs(self).env()))

    def test_critical_and_exposed_port_checks(self):
        fs = Rootfs(self)
        fs.write("/proc/net/tcp", TCP_HEADER + tcp_line(0, "00000000:0050"))
        self.assertEqual(run_check("HG-NET-009", fs.env())[0], "pass")
        self.assertEqual(run_check("HG-NET-010", fs.env())[0], "pass")
        fs.write("/proc/net/tcp", TCP_HEADER + tcp_line(0, "00000000:0017") + tcp_line(1, "00000000:18EB") + tcp_line(2, "00000000:0CEA")
                 + tcp_line(3, "00000000:01BD"))
        status, ev = run_check("HG-NET-009", fs.env())
        self.assertEqual((status, "telnet/23" in ev, "redis/6379" in ev), ("fail", True, True))
        status, ev = run_check("HG-NET-010", fs.env())
        self.assertEqual((status, "mysql/3306" in ev, "smb/445" in ev), ("fail", True, True))

    def test_localhost_only_services_are_fine(self):
        fs = Rootfs(self).write("/proc/net/tcp", TCP_HEADER + tcp_line(0, "0100007F:18EB") + tcp_line(1, "0100007F:0CEA"))
        self.assertEqual(run_check("HG-NET-009", fs.env())[0], "pass")


class ServiceAndSystemTests(unittest.TestCase):
    def setUp(self):
        self.fs = Rootfs(self)

    def enable(self, unit, target="multi-user.target.wants"):
        self.fs.write("/lib/systemd/system/" + unit, "")
        self.fs.symlink("/etc/systemd/system/%s/%s" % (target, unit), "/lib/systemd/system/" + unit)

    def test_firewall_variants(self):
        self.assertEqual(run_check("HG-NET-011", self.fs.env())[0], "fail")
        self.fs.write("/etc/ufw/ufw.conf", "# c\nENABLED=no\n")
        self.assertEqual(run_check("HG-NET-011", self.fs.env())[0], "fail")
        self.fs.write("/etc/ufw/ufw.conf", "ENABLED=yes\n")
        self.assertEqual(run_check("HG-NET-011", self.fs.env())[0], "pass")
        fs2 = Rootfs(self)
        fs2.write("/etc/nftables.conf", "flush ruleset\n")
        self.assertEqual(run_check("HG-NET-011", fs2.env())[0], "warn")
        fs3 = Rootfs(self)
        fs3.write("/lib/systemd/system/firewalld.service", "")
        fs3.symlink("/etc/systemd/system/multi-user.target.wants/firewalld.service", "/lib/systemd/system/firewalld.service")
        self.assertEqual(run_check("HG-NET-011", fs3.env())[0], "pass")

    def test_legacy_and_unneeded_services(self):
        self.fs.mkdir("/etc/systemd/system")
        self.assertEqual(run_check("HG-SVC-001", self.fs.env())[0], "pass")
        self.assertEqual(run_check("HG-SVC-002", self.fs.env())[0], "pass")
        self.enable("telnet.socket", "sockets.target.wants")
        self.enable("avahi-daemon.service")
        status, ev = run_check("HG-SVC-001", self.fs.env())
        self.assertEqual((status, "telnet.socket" in ev), ("fail", True))
        status, ev = run_check("HG-SVC-002", self.fs.env())
        self.assertEqual((status, "avahi-daemon.service" in ev), ("fail", True))

    def test_services_skip_without_systemd(self):
        self.assertEqual(run_check("HG-SVC-001", self.fs.env())[0], "skip")

    def test_inetd(self):
        self.assertEqual(run_check("HG-SVC-003", self.fs.env())[0], "skip")
        self.fs.write("/etc/inetd.conf", "# telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd\n")
        self.assertEqual(run_check("HG-SVC-003", self.fs.env())[0], "pass")
        self.fs.write("/etc/inetd.conf", "telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd\n")
        self.assertEqual(run_check("HG-SVC-003", self.fs.env())[0], "fail")
        fs2 = Rootfs(self)
        fs2.write("/etc/xinetd.d/tftp", "service tftp\n{\n  disable = no\n}\n")
        self.assertEqual(run_check("HG-SVC-003", fs2.env())[1].count("xinetd:tftp"), 1)

    def test_automatic_updates(self):
        self.assertEqual(run_check("HG-UPD-001", self.fs.env())[0], "skip")
        self.fs.write("/etc/debian_version", "12\n")
        self.assertEqual(run_check("HG-UPD-001", self.fs.env())[0], "fail")
        self.fs.write("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
        self.assertEqual(run_check("HG-UPD-001", self.fs.env())[0], "pass")
        fs2 = Rootfs(self)
        fs2.write("/etc/redhat-release", "Fedora 40\n")
        self.assertEqual(run_check("HG-UPD-001", fs2.env())[0], "fail")
        fs2.write("/usr/lib/systemd/system/dnf-automatic.timer", "")
        fs2.symlink("/etc/systemd/system/timers.target.wants/dnf-automatic.timer", "/usr/lib/systemd/system/dnf-automatic.timer")
        self.assertEqual(run_check("HG-UPD-001", fs2.env())[0], "pass")

    def test_time_sync_logs_audit_and_core_dumps(self):
        self.assertEqual(run_check("HG-LOG-001", self.fs.env())[0], "fail")
        self.enable("chrony.service")
        self.assertEqual(run_check("HG-LOG-001", self.fs.env())[0], "pass")
        self.assertEqual(run_check("HG-LOG-002", self.fs.env())[0], "warn")
        self.fs.mkdir("/var/log/journal")
        self.assertEqual(run_check("HG-LOG-002", self.fs.env())[0], "pass")
        self.assertEqual(run_check("HG-LOG-003", self.fs.env())[0], "warn")
        self.fs.write("/etc/audit/auditd.conf", "")
        self.assertEqual(run_check("HG-LOG-003", self.fs.env())[0], "pass")
        self.assertEqual(run_check("HG-LOG-004", self.fs.env())[0], "warn")
        self.fs.write("/etc/security/limits.d/10-core.conf", "* hard core 0\n")
        self.assertEqual(run_check("HG-LOG-004", self.fs.env())[0], "pass")


if __name__ == "__main__":
    unittest.main()
