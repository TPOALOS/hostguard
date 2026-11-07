"""Helpers shared by check modules: table-driven permission and sysctl checks, small parsers."""
import re

from ..model import check, fail, ok, skip, warn, PLATFORMS


def perm_check(cid, path, max_mode, title, severity, why, fix, category="Files", owner=0, platforms=PLATFORMS):
    """Fail when `path` is more permissive than max_mode or not owned by `owner` (uid)."""
    @check(cid, title, category, severity, why, fix, platforms)
    def _perm(env):
        st = env.stat(path)
        if st is None:
            return skip("%s does not exist" % path)
        mode, uid, _gid = st
        problems = []
        if mode & ~max_mode & 0o7777:
            problems.append("mode is %04o, should be %04o or stricter" % (mode, max_mode))
        if owner is not None and not env.ignore_ownership and uid != owner:
            problems.append("owned by uid %d, expected %d" % (uid, owner))
        return fail("%s: %s" % (path, "; ".join(problems))) if problems else ok("%s mode %04o" % (path, mode))
    return _perm


def read_int_file(env, path):
    text = env.read_text(path)
    if text is None:
        return None
    try:
        return int(text.split()[0])
    except (ValueError, IndexError):
        return None


def sysctl_check(cid, key, accept, expect, title, severity, why, fix, category="Kernel"):
    """Linux sysctl through /proc/sys. `accept(value) -> bool`; `expect` is the human wording of the goal."""
    path = "/proc/sys/" + key.replace(".", "/")

    @check(cid, title, category, severity, why, fix, ("linux",))
    def _sysctl(env):
        value = read_int_file(env, path)
        if value is None:
            return skip("%s is not available" % key)
        return ok("%s = %d" % (key, value)) if accept(value) else fail("%s = %d, expected %s" % (key, value, expect))
    return _sysctl


def parse_login_defs(text):
    out = {}
    for line in (text or "").splitlines():
        line = line.split("#")[0].strip()
        if line:
            parts = line.split(None, 1)
            if len(parts) == 2:
                out[parts[0]] = parts[1].strip()
    return out


def parse_passwd(text):
    """Yield dicts for well-formed /etc/passwd lines."""
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and not line.startswith("#") and parts[2].lstrip("-").isdigit():
            yield {"name": parts[0], "uid": int(parts[2]), "gid": parts[3], "home": parts[5], "shell": parts[6].strip()}


def home_dirs(env):
    """(user, path) for home directories found under /home, /Users and /root."""
    out = []
    for base in ("/home", "/Users"):
        for name in env.listdir(base):
            if name not in ("Shared", "Guest", ".localized") and env.is_dir("%s/%s" % (base, name)):
                out.append((name, "%s/%s" % (base, name)))
    if env.is_dir("/root"):
        out.append(("root", "/root"))
    return out


def short_list(items, limit=6):
    items = list(items)
    return ", ".join(items[:limit]) + (" (+%d more)" % (len(items) - limit) if len(items) > limit else "")


__all__ = ["perm_check", "sysctl_check", "read_int_file", "parse_login_defs", "parse_passwd", "home_dirs", "short_list",
           "check", "ok", "fail", "warn", "skip", "re"]
