"""Services that should not run on most machines (Linux, systemd and inetd)."""
import fnmatch

from ..model import check, fail, ok, skip
from .common import short_list


def enabled_units(env):
    """Names of units enabled through /etc/systemd/system/*.wants symlinks."""
    units = set()
    for target in env.listdir("/etc/systemd/system"):
        if target.endswith(".wants"):
            units.update(env.listdir("/etc/systemd/system/" + target))
    return units


LEGACY = ("telnet.socket", "telnetd.service", "rsh.socket", "rlogin.socket", "rexec.socket", "tftp.socket", "tftpd-hpa.service",
          "atftpd.service", "ypserv.service", "talk.socket", "ntalk.socket")
UNNEEDED = ("avahi-daemon.service", "cups.service", "cups.socket", "rpcbind.service", "rpcbind.socket", "snmpd.service",
            "nfs-server.service", "smbd.service", "vsftpd.service", "proftpd.service", "isc-dhcp-server.service", "bluetooth.service")


@check("HG-SVC-001", "No legacy remote-access or file-transfer services are enabled", "Services", "HIGH",
       "Telnet, r-services and TFTP send data and credentials in clear text.", "systemctl disable --now UNIT, then remove the package.", ("linux",))
def _legacy(env):
    if not env.is_dir("/etc/systemd/system"):
        return skip("systemd unit directory not found")
    bad = sorted(set(enabled_units(env)) & set(LEGACY))
    return fail("enabled: %s" % short_list(bad)) if bad else ok("none of the legacy services are enabled")


@check("HG-SVC-002", "Unneeded network services are not enabled", "Services", "LOW",
       "Every running network service is attack surface; disable what you do not use.", "systemctl disable --now UNIT for services you do not need.", ("linux",))
def _unneeded(env):
    if not env.is_dir("/etc/systemd/system"):
        return skip("systemd unit directory not found")
    bad = sorted(set(enabled_units(env)) & set(UNNEEDED))
    return fail("enabled (confirm you need them): %s" % short_list(bad)) if bad else ok("none of the commonly unneeded services are enabled")


@check("HG-SVC-003", "inetd/xinetd super-servers have no active services", "Services", "MEDIUM",
       "Super-servers often host old, unauthenticated services.", "Comment out services in /etc/inetd.conf; set 'disable = yes' in /etc/xinetd.d/*.", ("linux",))
def _inetd(env):
    active = []
    text = env.read_text("/etc/inetd.conf")
    for line in (text or "").splitlines():
        if line.strip() and not line.strip().startswith("#"):
            active.append("inetd:" + line.split()[0])
    for name in env.listdir("/etc/xinetd.d"):
        body = env.read_text("/etc/xinetd.d/" + name) or ""
        flags = [l.split("#")[0].replace(" ", "").lower() for l in body.splitlines()]
        if "disable=no" in flags:
            active.append("xinetd:" + name)
    if text is None and not env.is_dir("/etc/xinetd.d"):
        return skip("inetd/xinetd not installed")
    return fail("active: %s" % short_list(active)) if active else ok("no active super-server services")
