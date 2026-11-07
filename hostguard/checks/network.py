"""Network exposure: kernel network settings, listening services, firewall."""
import ipaddress

from ..model import check, fail, ok, skip, warn
from .common import short_list, sysctl_check

sysctl_check("HG-NET-001", "net.ipv4.conf.all.accept_redirects", lambda v: v == 0, "0", "ICMP redirects are not accepted", "MEDIUM",
             "Forged redirects can reroute your traffic through an attacker.", "sysctl -w net.ipv4.conf.all.accept_redirects=0 (persist in /etc/sysctl.d/)", "Network")
sysctl_check("HG-NET-002", "net.ipv4.conf.all.send_redirects", lambda v: v == 0, "0", "ICMP redirects are not sent", "LOW",
             "Only routers should send redirects.", "sysctl -w net.ipv4.conf.all.send_redirects=0", "Network")
sysctl_check("HG-NET-003", "net.ipv4.conf.all.accept_source_route", lambda v: v == 0, "0", "Source-routed packets are refused", "MEDIUM",
             "Source routing lets senders dictate the path and bypass filters.", "sysctl -w net.ipv4.conf.all.accept_source_route=0", "Network")
sysctl_check("HG-NET-004", "net.ipv4.tcp_syncookies", lambda v: v == 1, "1", "TCP SYN cookies are enabled", "MEDIUM",
             "SYN cookies keep the host reachable during SYN floods.", "sysctl -w net.ipv4.tcp_syncookies=1", "Network")
sysctl_check("HG-NET-005", "net.ipv4.conf.all.rp_filter", lambda v: v >= 1, "1 or 2", "Reverse-path filtering is on", "LOW",
             "Drops packets with spoofed source addresses.", "sysctl -w net.ipv4.conf.all.rp_filter=1", "Network")
sysctl_check("HG-NET-006", "net.ipv4.icmp_echo_ignore_broadcasts", lambda v: v == 1, "1", "Broadcast pings are ignored", "LOW",
             "Prevents the host from joining smurf-style amplification.", "sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1", "Network")
sysctl_check("HG-NET-007", "net.ipv4.conf.all.log_martians", lambda v: v == 1, "1", "Impossible-source packets are logged", "LOW",
             "Gives visibility into spoofing attempts.", "sysctl -w net.ipv4.conf.all.log_martians=1", "Network")
sysctl_check("HG-NET-008", "net.ipv4.ip_forward", lambda v: v == 0, "0 (unless this host is a router)", "IP forwarding is off", "LOW",
             "A forwarding host can be used to relay traffic between networks.", "sysctl -w net.ipv4.ip_forward=0 if this is not a router or container host", "Network")

# Ports that should rarely, if ever, be reachable from other machines.
CRITICAL_PORTS = {23: "telnet", 512: "rexec", 513: "rlogin", 514: "rsh", 2375: "docker-api", 6379: "redis", 11211: "memcached",
                  27017: "mongodb", 9200: "elasticsearch", 5900: "vnc", 21: "ftp", 69: "tftp"}
EXPOSED_PORTS = {3306: "mysql", 5432: "postgresql", 1433: "mssql", 445: "smb", 139: "netbios", 2049: "nfs", 111: "rpcbind", 3389: "rdp"}


def _hex_ip(h):
    raw = bytes.fromhex(h)
    if len(raw) == 4:
        return ipaddress.IPv4Address(raw[::-1])
    return ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))


def listening_ports(env):
    """Return a sorted list of (address, port) accepting connections from outside loopback, or None if unknown."""
    found, known = set(), False
    if env.platform == "linux":
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            text = env.read_text(path)
            if text is None:
                continue
            known = True
            for line in text.splitlines()[1:]:
                f = line.split()
                if len(f) > 3 and f[3] == "0A":
                    try:
                        host, port = f[1].split(":")
                        ip = _hex_ip(host)
                    except ValueError:
                        continue
                    if not ip.is_loopback:
                        found.add((str(ip), int(port, 16)))
    else:
        res = env.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"])
        if res is not None and res.rc in (0, 1):
            known = True
            for line in res.out.splitlines():
                if line.startswith("n") and ":" in line:
                    host, _, port = line[1:].rpartition(":")
                    host = host.strip("[]")
                    if port.isdigit() and host not in ("127.0.0.1", "::1", "localhost"):
                        found.add((host, int(port)))
    return sorted(found) if known else None


def _port_check(cid, title, severity, why, fix, table):
    @check(cid, title, "Network", severity, why, fix)
    def _ports(env):
        ports = listening_ports(env)
        if ports is None:
            return skip("could not list listening sockets")
        bad = sorted({"%s/%d" % (table[p], p) for _a, p in ports if p in table})
        return fail("reachable from the network: %s" % short_list(bad)) if bad else ok("%d listening socket(s) checked" % len(ports))
    return _ports


_port_check("HG-NET-009", "No insecure or unauthenticated services listen on the network", "HIGH",
            "Telnet, r-services, FTP, VNC and unauthenticated data stores are routinely compromised when exposed.",
            "Stop the service, bind it to 127.0.0.1, or firewall the port (see `ss -tlnp` / `lsof -iTCP -sTCP:LISTEN`).", CRITICAL_PORTS)
_port_check("HG-NET-010", "Databases and file-sharing services are not exposed broadly", "MEDIUM",
            "Databases, SMB, NFS and RDP are frequent targets and lateral-movement paths.",
            "Bind to localhost or restrict with a firewall to the hosts that need access.", EXPOSED_PORTS)


@check("HG-NET-011", "A host firewall is active", "Network", "MEDIUM",
       "A host firewall limits what an attacker can reach after a foothold elsewhere.",
       "Enable ufw (ufw enable), firewalld or an nftables ruleset.", ("linux",))
def _firewall(env):
    ufw = env.read_text("/etc/ufw/ufw.conf")
    if ufw is not None:
        return ok("ufw is enabled") if any(l.replace(" ", "").lower() == "enabled=yes" for l in ufw.splitlines()) else fail("ufw is installed but disabled")
    from .services import enabled_units
    units = enabled_units(env)
    for unit in ("firewalld.service", "nftables.service", "netfilter-persistent.service", "iptables.service"):
        if unit in units:
            return ok("%s is enabled" % unit)
    if env.exists("/etc/nftables.conf") or env.exists("/etc/sysconfig/iptables"):
        return warn("firewall rules are defined but no service that loads them was detected")
    return fail("no firewall manager (ufw, firewalld, nftables) detected")
