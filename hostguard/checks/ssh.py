"""SSH server (sshd) hardening. Skipped on machines without an sshd configuration."""
import fnmatch
import posixpath

from ..model import FAIL, check, fail, ok, skip, warn
from .common import perm_check, short_list

WEAK = ("3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com", "hmac-ripemd160",
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
CONFIG = "/etc/ssh/sshd_config"


def _strip_comment(line):
    """Drop a trailing comment: an unquoted # at the start of a word, as OpenSSH reads it."""
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line


def _read(env, path, settings, depth):
    text = env.read_text(path)
    if text is None or depth > 5:
        return
    for raw in text.splitlines():
        line = _strip_comment(raw.strip())
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1) if "=" in line.split(None, 1)[0] else line.split(None, 1)
        key, value = parts[0].lower(), (parts[1].strip().strip('"') if len(parts) > 1 else "")
        if key == "match":
            return                                  # everything after Match is conditional: not evaluated
        if key == "include":
            for pattern in value.split():
                full = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                folder, name = posixpath.split(full)
                for fname in fnmatch.filter(env.listdir(folder), name):
                    _read(env, folder + "/" + fname, settings, depth + 1)
            continue
        if key not in settings:                     # first occurrence wins, like OpenSSH
            settings[key] = value
            settings.origins[key] = path


class SshdSettings(dict):
    """sshd settings plus, in .origins, the file each one came from."""
    def __init__(self):
        super().__init__()
        self.origins = {}


def load_sshd(env):
    """Global sshd settings (lowercase keys, first value wins), or None when sshd is not configured."""
    if not env.exists(CONFIG):
        return None
    settings = SshdSettings()
    _read(env, CONFIG, settings, 0)
    return settings


def _with_origin(outcome, settings):
    """Name the drop-in file when a failing value comes from an Include, so the fix goes to the right file."""
    if outcome.status != FAIL or not outcome.evidence:
        return outcome
    key = outcome.evidence.split(None, 1)[0].lower()
    origin = settings.origins.get(key)
    if origin and origin != CONFIG:
        outcome.evidence += " (set in %s, which is read before later lines of %s)" % (origin, CONFIG)
    return outcome


def ssh_check(cid, title, severity, why, fix, judge):
    """judge(settings) -> Outcome; the check is skipped when no sshd config exists."""
    @check(cid, title, "SSH", severity, why, fix)
    def _ssh(env):
        s = load_sshd(env)
        return skip("no sshd configuration found") if s is None else _with_origin(judge(s), s)
    return _ssh


def _seconds(value):
    import re
    m = re.match(r"^(\d+)([smhdw]?)$", value.strip().lower())
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)] if m else None


ssh_check("HG-SSH-001", "SSH root login is not allowed with a password", "HIGH",
          "Direct root logins make brute-force attacks far more rewarding.",
          "Set 'PermitRootLogin no' (or 'prohibit-password') in /etc/ssh/sshd_config and reload sshd.",
          lambda s: fail("PermitRootLogin yes") if s.get("permitrootlogin", "").lower() == "yes"
          else ok("PermitRootLogin %s" % s.get("permitrootlogin", "(default: prohibit-password)")))

ssh_check("HG-SSH-002", "SSH password authentication is disabled", "MEDIUM",
          "Passwords can be guessed or phished; keys cannot be brute-forced over the network.",
          "Set 'PasswordAuthentication no' after confirming key-based login works, then reload sshd.",
          lambda s: ok("PasswordAuthentication no") if s.get("passwordauthentication", "").lower() == "no"
          else fail("PasswordAuthentication %s" % s.get("passwordauthentication", "(unset; OpenSSH default is yes)")))

ssh_check("HG-SSH-003", "SSH forbids empty passwords", "HIGH", "Accounts with empty passwords would be open to anyone.",
          "Set 'PermitEmptyPasswords no'.",
          lambda s: fail("PermitEmptyPasswords yes") if s.get("permitemptypasswords", "").lower() == "yes" else ok("PermitEmptyPasswords is not enabled"))

ssh_check("HG-SSH-004", "Only SSH protocol 2 is accepted", "HIGH", "SSH protocol 1 has known cryptographic weaknesses.",
          "Remove 'Protocol 1' (modern OpenSSH already refuses it).",
          lambda s: fail("Protocol %s" % s["protocol"]) if "1" in s.get("protocol", "2").split(",") else ok("protocol 2 only"))

ssh_check("HG-SSH-005", "SSH X11 forwarding is off", "LOW", "X11 forwarding exposes the client's display to the server.",
          "Set 'X11Forwarding no' unless you need it.",
          lambda s: fail("X11Forwarding yes") if s.get("x11forwarding", "").lower() == "yes" else ok("X11Forwarding is not enabled"))


def _max_tries(s):
    v = s.get("maxauthtries")
    if v is None:
        return fail("MaxAuthTries unset (OpenSSH default is 6)")
    return ok("MaxAuthTries %s" % v) if v.isdigit() and int(v) <= 4 else fail("MaxAuthTries %s, expected 4 or less" % v)


ssh_check("HG-SSH-006", "SSH limits authentication attempts per connection", "LOW", "Fewer guesses per connection slow down brute-force tools.",
          "Set 'MaxAuthTries 3' or 4.", _max_tries)


def _grace(s):
    v = s.get("logingracetime")
    if v is None:
        return fail("LoginGraceTime unset (OpenSSH default is 120 s)")
    secs = _seconds(v)
    return ok("LoginGraceTime %s" % v) if secs is not None and 0 < secs <= 60 else fail("LoginGraceTime %s, expected 1-60 seconds" % v)


ssh_check("HG-SSH-007", "SSH login grace time is short", "LOW", "Long windows let unauthenticated connections pile up.",
          "Set 'LoginGraceTime 30'.", _grace)

ssh_check("HG-SSH-008", "SSH does not honour user-supplied environment", "MEDIUM", "PermitUserEnvironment can be used to bypass restrictions.",
          "Set 'PermitUserEnvironment no'.",
          lambda s: fail("PermitUserEnvironment yes") if s.get("permituserenvironment", "").lower() == "yes" else ok("PermitUserEnvironment is not enabled"))


def _algorithms(s):
    bad = []
    for key in ("ciphers", "macs", "kexalgorithms"):
        value = s.get(key, "")
        if value[:1] == "-":
            continue
        for tok in value.lstrip("+^").split(","):
            if tok.strip().lower() in WEAK:
                bad.append(tok.strip())
    return fail("weak algorithms enabled: %s" % short_list(sorted(set(bad)))) if bad else ok("no weak algorithms configured explicitly")


ssh_check("HG-SSH-009", "SSH has no weak ciphers, MACs or key exchanges configured", "MEDIUM",
          "CBC ciphers, MD5/SHA-1 MACs and small DH groups are obsolete.", "Remove them from Ciphers/MACs/KexAlgorithms or delete the override.", _algorithms)


def _alive(s):
    v = s.get("clientaliveinterval")
    if v is None or v == "0":
        return warn("ClientAliveInterval is not set; idle sessions are never dropped")
    secs = _seconds(v)
    return ok("ClientAliveInterval %s" % v) if secs is not None and secs <= 900 else warn("ClientAliveInterval %s is long" % v)


ssh_check("HG-SSH-010", "SSH drops idle sessions", "LOW", "Idle sessions left open are an easy target.",
          "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 2'.", _alive)

ssh_check("HG-SSH-011", "SSH host-based authentication is off", "MEDIUM", "Host-based trust lets one compromised host reach many.",
          "Set 'HostbasedAuthentication no' and 'IgnoreRhosts yes'.",
          lambda s: fail("host-based authentication or rhosts is enabled")
          if s.get("hostbasedauthentication", "").lower() == "yes" or s.get("ignorerhosts", "").lower() == "no"
          else ok("host-based authentication is not enabled"))

ssh_check("HG-SSH-012", "SSH does not run with LogLevel QUIET", "LOW", "QUIET suppresses the logs you need after an incident.",
          "Use LogLevel INFO or VERBOSE.",
          lambda s: fail("LogLevel QUIET") if s.get("loglevel", "").lower() == "quiet" else ok("LogLevel %s" % s.get("loglevel", "(default: INFO)")))

ssh_check("HG-SSH-013", "SSH does not forward gateway ports or tunnels", "LOW", "GatewayPorts and tunnels can turn the host into a pivot.",
          "Set 'GatewayPorts no' and 'PermitTunnel no' unless required.",
          lambda s: fail("GatewayPorts or PermitTunnel is enabled")
          if s.get("gatewayports", "no").lower() not in ("no",) or s.get("permittunnel", "no").lower() not in ("no",)
          else ok("no gateway ports or tunnels"))

perm_check("HG-SSH-014", CONFIG, 0o644, "sshd_config is owned by root and not writable by others", "HIGH",
           "Whoever can edit sshd_config controls who can log in.", "chmod 644 /etc/ssh/sshd_config && chown root /etc/ssh/sshd_config", category="SSH")


@check("HG-SSH-015", "SSH host private keys are readable only by root", "SSH", "HIGH",
       "A readable host key lets others impersonate the server.", "chmod 600 /etc/ssh/ssh_host_*_key")
def _host_keys(env):
    keys = [n for n in env.listdir("/etc/ssh") if n.startswith("ssh_host_") and n.endswith("_key")]
    if not keys:
        return skip("no host keys found")
    bad = ["%s (%04o)" % (n, env.stat("/etc/ssh/" + n)[0]) for n in keys if env.stat("/etc/ssh/" + n)[0] & 0o077]
    return fail("loose permissions: %s" % short_list(bad)) if bad else ok("%d host key(s) with strict permissions" % len(keys))
