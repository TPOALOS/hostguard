"""Accounts, passwords and privilege configuration."""
import collections

from ..model import check, fail, ok, skip, warn
from .common import home_dirs, parse_login_defs, parse_passwd, short_list

NO_LOGIN = ("nologin", "false", "sync", "shutdown", "halt")


def _passwd(env):
    text = env.read_text("/etc/passwd")
    return None if text is None else list(parse_passwd(text))


@check("HG-ACC-001", "Only root has UID 0", "Accounts", "HIGH",
       "Any other UID 0 account is a second root, often a backdoor.", "Remove or renumber the extra UID 0 accounts listed in /etc/passwd.")
def _uid0(env):
    users = _passwd(env)
    if users is None:
        return skip("/etc/passwd not found")
    extra = [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"]
    return fail("extra UID 0 accounts: %s" % short_list(extra)) if extra else ok("root is the only UID 0 account")


@check("HG-ACC-002", "No account has an empty password", "Accounts", "HIGH",
       "An empty password field allows login without a password.", "Lock the account (passwd -l NAME) or set a password.", ("linux",))
def _empty_pw(env):
    text = env.read_text("/etc/shadow")
    if text is None:
        return skip("/etc/shadow not found")
    empty = [l.split(":")[0] for l in text.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
    return fail("empty passwords: %s" % short_list(empty)) if empty else ok("no empty password fields")


@check("HG-ACC-003", "System accounts cannot log in interactively", "Accounts", "MEDIUM",
       "Service accounts with real shells can be abused after a service compromise.", "usermod -s /usr/sbin/nologin NAME for each listed account.", ("linux",))
def _system_shells(env):
    users = _passwd(env)
    if users is None:
        return skip("/etc/passwd not found")
    bad = [u["name"] for u in users if 0 < u["uid"] < 1000 and u["shell"].rsplit("/", 1)[-1] not in NO_LOGIN and u["shell"]]
    return fail("system accounts with login shells: %s" % short_list(bad)) if bad else ok("all system accounts have non-login shells")


def _login_defs(env):
    text = env.read_text("/etc/login.defs")
    return None if text is None else parse_login_defs(text)


@check("HG-ACC-004", "Passwords expire within a year", "Accounts", "LOW",
       "Very old passwords have had more time to leak.", "Set 'PASS_MAX_DAYS 365' (or less) in /etc/login.defs.", ("linux",))
def _pass_max(env):
    d = _login_defs(env)
    if d is None:
        return skip("/etc/login.defs not found")
    v = d.get("PASS_MAX_DAYS")
    if v is None or not v.lstrip("-").isdigit():
        return warn("PASS_MAX_DAYS is not set")
    return ok("PASS_MAX_DAYS %s" % v) if 0 < int(v) <= 365 else fail("PASS_MAX_DAYS %s (99999 means never)" % v)


@check("HG-ACC-005", "Minimum password length is at least 8", "Accounts", "LOW",
       "Short passwords fall quickly to guessing.", "Set 'minlen = 12' in /etc/security/pwquality.conf (or PASS_MIN_LEN in login.defs).", ("linux",))
def _min_len(env):
    for path in ("/etc/security/pwquality.conf",):
        text = env.read_text(path)
        for line in (text or "").splitlines():
            line = line.split("#")[0].replace(" ", "")
            if line.startswith("minlen="):
                v = line.split("=", 1)[1]
                return ok("minlen %s" % v) if v.isdigit() and int(v) >= 8 else fail("minlen %s" % v)
    d = _login_defs(env) or {}
    v = d.get("PASS_MIN_LEN")
    if v and v.isdigit():
        return ok("PASS_MIN_LEN %s" % v) if int(v) >= 8 else fail("PASS_MIN_LEN %s" % v)
    return warn("no minimum password length configured here (PAM may still enforce one)")


@check("HG-ACC-006", "Default umask blocks group/other write access", "Accounts", "LOW",
       "A permissive umask creates files others can modify.", "Set 'UMASK 027' (or at least 022) in /etc/login.defs.", ("linux",))
def _umask(env):
    d = _login_defs(env)
    if d is None:
        return skip("/etc/login.defs not found")
    v = d.get("UMASK")
    try:
        mask = int(v, 8)
    except (TypeError, ValueError):
        return warn("UMASK is not set in login.defs")
    return ok("UMASK %s" % v) if mask & 0o022 == 0o022 else fail("UMASK %s leaves group/other write permission" % v)


@check("HG-ACC-007", "sudo does not grant passwordless access broadly", "Accounts", "MEDIUM",
       "NOPASSWD rules let any process running as that user become root.", "Remove NOPASSWD from sudoers rules where possible (use visudo).")
def _nopasswd(env):
    files = ["/etc/sudoers"] + ["/etc/sudoers.d/" + n for n in env.listdir("/etc/sudoers.d") if not n.startswith(".") and "~" not in n]
    if not env.exists("/etc/sudoers"):
        return skip("sudo is not configured")
    hits = []
    for path in files:
        text = env.read_text(path)
        for line in (text or "").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "NOPASSWD" in line:
                hits.append("%s: %s" % (path.rsplit("/", 1)[-1], line[:60]))
    return fail("NOPASSWD rules: %s" % short_list(hits, 3)) if hits else ok("no NOPASSWD rules")


@check("HG-ACC-008", "No duplicate user names or UIDs", "Accounts", "LOW",
       "Duplicates make auditing and file ownership ambiguous.", "Renumber or remove the duplicates in /etc/passwd.", ("linux",))
def _duplicates(env):
    users = _passwd(env)
    if users is None:
        return skip("/etc/passwd not found")
    names = collections.Counter(u["name"] for u in users)
    uids = collections.Counter(u["uid"] for u in users)
    dups = [n for n, c in names.items() if c > 1] + ["uid %d" % u for u, c in uids.items() if c > 1 and u != 0]
    return fail("duplicates: %s" % short_list(dups)) if dups else ok("no duplicates")


@check("HG-ACC-009", "No .rhosts or hosts.equiv trust files", "Accounts", "HIGH",
       "r-command trust files allow password-less logins from other hosts.", "Delete /etc/hosts.equiv and ~/.rhosts files.")
def _rhosts(env):
    found = []
    text = env.read_text("/etc/hosts.equiv")
    if text and any(l.strip() and not l.strip().startswith("#") for l in text.splitlines()):
        found.append("/etc/hosts.equiv")
    for _user, home in home_dirs(env):
        if env.exists(home + "/.rhosts"):
            found.append(home + "/.rhosts")
    return fail("trust files present: %s" % short_list(found)) if found else ok("no trust files found")
