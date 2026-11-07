"""Build docs/sample-report.html from a deliberately weak, entirely fake Linux filesystem:
    python3 examples/make_sample_report.py
No real machine is read; everything is created in a temporary directory."""
import os
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from hostguard import engine, report  # noqa: E402
from hostguard.env import Env  # noqa: E402


def build(root):
    def write(path, text="", mode=0o644):
        full = os.path.join(root, path.lstrip("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)
        os.chmod(full, mode)
    write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 10\nCiphers aes128-cbc,aes256-ctr\n")
    write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nwww-data:x:33:33::/var/www:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
    write("/etc/shadow", "root:$6$fake:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n", 0o644)
    write("/etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    write("/etc/login.defs", "PASS_MAX_DAYS 99999\nUMASK 002\n")
    write("/etc/app/settings.conf", "", 0o666)
    write("/etc/debian_version", "12\n")
    write("/home/alice/.ssh/id_ed25519", "fake-not-a-key\n", 0o644)
    write("/proc/sys/kernel/randomize_va_space", "0\n")
    write("/proc/sys/net/ipv4/tcp_syncookies", "0\n")
    write("/proc/sys/net/ipv4/conf/all/accept_redirects", "1\n")
    write("/proc/sys/fs/suid_dumpable", "2\n")
    write("/proc/cmdline", "root=/dev/sda1 mitigations=off\n")
    write("/proc/net/tcp", "  sl  local_address rem_address   st\n   0: 00000000:0017 00000000:0000 0A 0 0 0 0 0 0 1 1\n"
                           "   1: 00000000:18EB 00000000:0000 0A 0 0 0 0 0 0 1 1\n")
    os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
    os.chmod(os.path.join(root, "tmp"), 0o777)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        build(tmp)
        env = Env(root=tmp, platform="linux", ignore_ownership=True, environ={"PATH": "/usr/bin:/bin"})
        rep = report.build_report(env, engine.run_checks(env), now=1_700_000_000)
        out = os.path.join(ROOT, "docs", "sample-report.html")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(report.render_html(rep))
        print("wrote %s (score %s, grade %s)" % (os.path.normpath(out), rep["score"], rep["grade"]))
