"""File and directory permissions."""
import os

from ..model import check, fail, ok, skip, warn
from .common import home_dirs, perm_check, short_list

perm_check("HG-FIL-001", "/etc/passwd", 0o644, "/etc/passwd is not writable by others", "HIGH",
           "Anyone who can edit /etc/passwd can create accounts or change UIDs.", "chmod 644 /etc/passwd && chown root /etc/passwd")
perm_check("HG-FIL-002", "/etc/shadow", 0o640, "/etc/shadow is not readable by ordinary users", "HIGH",
           "Readable password hashes can be cracked offline.", "chmod 640 /etc/shadow (or 600) and chown root:shadow", platforms=("linux",))
perm_check("HG-FIL-003", "/etc/group", 0o644, "/etc/group is not writable by others", "MEDIUM",
           "Editable group files allow privilege escalation via group membership.", "chmod 644 /etc/group && chown root /etc/group", platforms=("linux",))
perm_check("HG-FIL-004", "/etc/gshadow", 0o640, "/etc/gshadow is not readable by ordinary users", "MEDIUM",
           "Group password hashes should stay private.", "chmod 640 /etc/gshadow", platforms=("linux",))
perm_check("HG-FIL-005", "/etc/sudoers", 0o440, "/etc/sudoers is read-only and owned by root", "HIGH",
           "Whoever can edit sudoers can become root.", "chmod 440 /etc/sudoers && chown root /etc/sudoers")
perm_check("HG-FIL-006", "/etc/crontab", 0o600, "/etc/crontab is restricted to root", "MEDIUM",
           "Writable cron files run attacker code as root.", "chmod 600 /etc/crontab", platforms=("linux",), owner=0)
perm_check("HG-FIL-007", "/boot/grub/grub.cfg", 0o600, "Boot loader configuration is restricted", "LOW",
           "A readable grub.cfg can reveal boot passwords hashes and kernel options.", "chmod 600 /boot/grub/grub.cfg", platforms=("linux",))


@check("HG-FIL-008", "No world-writable files in /etc", "Files", "HIGH",
       "Any user could change system configuration.", "chmod o-w on each listed file.")
def _etc_writable(env):
    if not env.is_dir("/etc"):
        return skip("/etc not found")
    bad = [p for p, mode, is_dir, link in env.walk("/etc", max_depth=4) if mode & 0o002 and not link and not is_dir]
    return fail("%d world-writable file(s): %s" % (len(bad), short_list(bad, 4))) if bad else ok("none found (scanned /etc to depth 4)")


@check("HG-FIL-009", "/tmp and /var/tmp have the sticky bit", "Files", "HIGH",
       "Without the sticky bit users can delete or replace each other's temporary files.", "chmod 1777 /tmp /var/tmp")
def _sticky(env):
    bad, seen = [], 0
    for d in ("/tmp", "/var/tmp"):
        st = env.stat(d)
        if st is None:
            continue
        seen += 1
        if st[0] & 0o002 and not st[0] & 0o1000:
            bad.append(d)
    return skip("neither /tmp nor /var/tmp exists") if not seen else fail("world-writable without sticky bit: %s" % ", ".join(bad)) if bad else ok("sticky bit set")


@check("HG-FIL-010", "No world-writable directories in PATH", "Files", "HIGH",
       "An attacker could plant a program that gets run instead of a trusted command.", "Remove the directory from PATH or chmod o-w it.")
def _path(env):
    bad = []
    for d in env.environ.get("PATH", "").split(":"):
        if d in ("", ".") or not d.startswith("/"):
            bad.append("(current directory)" if d in ("", ".") else d)   # an empty entry means the current directory
            continue
        st = env.stat(d)
        if st and st[0] & 0o002 and not st[0] & 0o1000:
            bad.append(d)
    return fail("unsafe PATH entries: %s" % short_list(bad)) if bad else ok("PATH entries look safe")


@check("HG-FIL-011", "Home directories are not open to other users", "Files", "MEDIUM",
       "World-readable homes expose documents, history files and keys.", "chmod 750 /home/USER (or 700).", ("linux",))
def _homes(env):
    homes = [(u, h) for u, h in home_dirs(env) if h.startswith("/home/")]
    if not homes:
        return skip("no home directories under /home")
    bad = ["%s (%04o)" % (h, env.stat(h)[0]) for _u, h in homes if env.stat(h) and env.stat(h)[0] & 0o007]
    return fail("accessible to others: %s" % short_list(bad)) if bad else ok("%d home directories checked" % len(homes))


@check("HG-FIL-012", "SSH private keys in home directories are private", "Files", "HIGH",
       "A group- or world-readable private key can be copied by other users.", "chmod 600 ~/.ssh/id_* and chmod 700 ~/.ssh")
def _user_keys(env):
    bad, checked = [], 0
    for _user, home in home_dirs(env):
        for name in env.listdir(home + "/.ssh"):
            if name.startswith("id_") and not name.endswith(".pub"):
                st = env.stat("%s/.ssh/%s" % (home, name))
                if st:
                    checked += 1
                    if st[0] & 0o077:
                        bad.append("%s/.ssh/%s (%04o)" % (home, name, st[0]))
    if not checked:
        return skip("no private keys found")
    return fail("loose permissions: %s" % short_list(bad)) if bad else ok("%d private key(s) with strict permissions" % checked)
