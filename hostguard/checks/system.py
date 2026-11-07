"""Updates, logging and time synchronisation (Linux)."""
from ..model import check, fail, ok, skip, warn
from .services import enabled_units


@check("HG-UPD-001", "Automatic security updates are configured", "Updates", "MEDIUM",
       "Unpatched software is the most common way machines get compromised.",
       "Debian/Ubuntu: apt install unattended-upgrades. RHEL/Fedora: dnf install dnf-automatic and enable dnf-automatic.timer.", ("linux",))
def _auto_updates(env):
    if env.exists("/etc/debian_version"):
        text = env.read_text("/etc/apt/apt.conf.d/20auto-upgrades") or ""
        flat = text.replace(" ", "")
        if 'APT::Periodic::Unattended-Upgrade"1"' in flat or 'APT::Periodic::Unattended-Upgrade"2"' in flat:
            return ok("unattended-upgrades is enabled")
        return fail("unattended-upgrades is not enabled in /etc/apt/apt.conf.d/20auto-upgrades")
    if env.exists("/etc/redhat-release") or env.exists("/etc/fedora-release"):
        timers = [u for u in enabled_units(env) if u.startswith("dnf-automatic") or u.startswith("dnf5-automatic")]
        return ok("%s is enabled" % timers[0]) if timers else fail("no dnf-automatic timer is enabled")
    return skip("unsupported distribution for this check")


@check("HG-LOG-001", "Time synchronisation is configured", "Logging", "LOW",
       "Accurate clocks are needed for logs, certificates and Kerberos.", "Enable systemd-timesyncd, chrony or ntpd.", ("linux",))
def _time_sync(env):
    units = enabled_units(env)
    for u in ("chrony.service", "chronyd.service", "ntp.service", "ntpd.service", "systemd-timesyncd.service"):
        if u in units:
            return ok("%s is enabled" % u)
    if env.exists("/etc/chrony.conf") or env.exists("/etc/chrony/chrony.conf") or env.exists("/etc/ntp.conf"):
        return warn("time sync is configured but the service was not detected as enabled")
    return fail("no time synchronisation service detected")


@check("HG-LOG-002", "System logs are kept on disk", "Logging", "LOW",
       "Without persistent logs there is nothing to investigate after a reboot or compromise.", "Create /var/log/journal (persistent journald) or install rsyslog.", ("linux",))
def _persistent_logs(env):
    if env.is_dir("/var/log/journal") or env.exists("/var/log/syslog") or env.exists("/var/log/messages"):
        return ok("persistent logs found")
    return warn("no persistent system log found under /var/log")


@check("HG-LOG-003", "The audit daemon is installed", "Logging", "LOW",
       "auditd records security-relevant events such as privileged commands and file changes.", "Install and enable auditd (optional but recommended on servers).", ("linux",))
def _auditd(env):
    return ok("auditd configuration found") if env.exists("/etc/audit/auditd.conf") else warn("auditd is not installed")


@check("HG-LOG-004", "Core dumps are restricted", "Logging", "LOW",
       "Core dumps can contain passwords and keys from process memory.", "Add '* hard core 0' to /etc/security/limits.conf.", ("linux",))
def _core_dumps(env):
    files = ["/etc/security/limits.conf"] + ["/etc/security/limits.d/" + n for n in env.listdir("/etc/security/limits.d")]
    for path in files:
        for line in (env.read_text(path) or "").splitlines():
            parts = line.split("#")[0].split()
            if len(parts) >= 4 and parts[1] == "hard" and parts[2] == "core" and parts[3] == "0":
                return ok("core dumps limited in %s" % path)
    return warn("no 'hard core 0' limit found (fs.suid_dumpable still protects setuid programs)")
