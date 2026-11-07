"""macOS security settings, read with Apple's own read-only tools."""
from ..model import check, fail, ok, skip, warn

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
DARWIN = ("darwin",)


def _run(env, argv):
    res = env.run(argv)
    return None if res is None else res


def _defaults(env, domain, key):
    """Return (found, value) for a defaults key. (None, None) when `defaults` could not run."""
    res = env.run(["defaults", "read", domain, key])
    if res is None:
        return None, None
    return (res.rc == 0), res.out.strip()


@check("HG-MAC-001", "FileVault disk encryption is on", "macOS", "HIGH",
       "Without full-disk encryption anyone with the laptop can read your data.", "System Settings > Privacy & Security > FileVault > Turn On.", DARWIN)
def _filevault(env):
    res = _run(env, ["fdesetup", "status"])
    if res is None:
        return skip("could not run fdesetup")
    text = res.out.lower()
    return ok("FileVault is on") if "filevault is on" in text else fail("FileVault is off") if "filevault is off" in text else skip(res.out[:80])


@check("HG-MAC-002", "System Integrity Protection is enabled", "macOS", "HIGH",
       "SIP protects system files and processes from modification, even by root.", "Boot to Recovery and run 'csrutil enable'.", DARWIN)
def _sip(env):
    res = _run(env, ["csrutil", "status"])
    if res is None:
        return skip("could not run csrutil")
    text = res.out.lower()
    return ok("SIP is enabled") if "enabled" in text and "disabled" not in text else fail(res.out.strip()[:100])


@check("HG-MAC-003", "Gatekeeper is enabled", "macOS", "MEDIUM",
       "Gatekeeper blocks unsigned or unnotarized software by default.", "Run 'sudo spctl --master-enable'.", DARWIN)
def _gatekeeper(env):
    res = _run(env, ["spctl", "--status"])
    if res is None:
        return skip("could not run spctl")
    return ok("assessments enabled") if "assessments enabled" in res.out.lower() else fail(res.out.strip()[:100])


@check("HG-MAC-004", "The application firewall is on", "macOS", "MEDIUM",
       "The built-in firewall blocks unsolicited incoming connections to apps.", "System Settings > Network > Firewall > On.", DARWIN)
def _firewall(env):
    res = _run(env, [FIREWALL, "--getglobalstate"])
    if res is None:
        return skip("could not query the firewall")
    text = res.out.lower()
    return ok("firewall is enabled") if "enabled" in text else fail(res.out.strip()[:100])


@check("HG-MAC-005", "Firewall stealth mode is on", "macOS", "LOW",
       "Stealth mode stops the Mac answering probes such as ping and closed-port connections.", "System Settings > Network > Firewall > Options > Enable stealth mode.", DARWIN)
def _stealth(env):
    res = _run(env, [FIREWALL, "--getstealthmode"])
    if res is None:
        return skip("could not query the firewall")
    return ok("stealth mode enabled") if "is on" in res.out.lower() or "enabled" in res.out.lower() else warn("stealth mode is off")


def _flag_default(env, domain, key, cid_label, default_on):
    found, value = _defaults(env, domain, key)
    if found is None:
        return skip("could not run defaults")
    if not found:
        return ok("%s not set (system default is on)" % cid_label) if default_on else ok("%s not set (system default is off)" % cid_label)
    return ok("%s = %s" % (cid_label, value)) if value in ("1", "true") else fail("%s = %s" % (cid_label, value))


@check("HG-MAC-006", "macOS checks for software updates automatically", "macOS", "MEDIUM",
       "Updates deliver security fixes; automatic checks shorten the exposure window.", "System Settings > General > Software Update > Automatic updates.", DARWIN)
def _auto_check(env):
    return _flag_default(env, "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled", "AutomaticCheckEnabled", True)


@check("HG-MAC-007", "Security updates install automatically", "macOS", "MEDIUM",
       "Critical and XProtect updates should not wait for you.", "Enable 'Install Security Responses and system files' in Software Update settings.", DARWIN)
def _critical(env):
    return _flag_default(env, "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall", "CriticalUpdateInstall", True)


@check("HG-MAC-008", "The guest account is disabled", "macOS", "MEDIUM",
       "A guest session is an unauthenticated foothold on the machine.", "System Settings > Users & Groups > Guest User > Off.", DARWIN)
def _guest(env):
    found, value = _defaults(env, "/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
    if found is None:
        return skip("could not run defaults")
    return fail("GuestEnabled = 1") if found and value in ("1", "true") else ok("guest account is off")


@check("HG-MAC-009", "Automatic login is disabled", "macOS", "HIGH",
       "Automatic login bypasses the password for anyone who powers on the Mac.", "System Settings > Users & Groups > Automatically log in as > Off.", DARWIN)
def _autologin(env):
    found, value = _defaults(env, "/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
    if found is None:
        return skip("could not run defaults")
    return fail("automatic login is set for %s" % value) if found else ok("automatic login is off")


@check("HG-MAC-010", "A password is required after the screen saver or sleep", "macOS", "MEDIUM",
       "An unlocked, unattended Mac gives access to everything.", "System Settings > Lock Screen > Require password after screen saver begins.", DARWIN)
def _screen_lock(env):
    found, value = _defaults(env, "com.apple.screensaver", "askForPassword")
    if found is None:
        return skip("could not run defaults")
    if not found:
        return warn("askForPassword is not set for this user (a managed profile may enforce it)")
    return ok("askForPassword = 1") if value in ("1", "true") else fail("askForPassword = %s" % value)


@check("HG-MAC-011", "The screen locks within 5 seconds of the screen saver", "macOS", "LOW",
       "A long grace period lets someone walk up to an unlocked Mac.", "Set 'Require password' to immediately or 5 seconds.", DARWIN)
def _screen_delay(env):
    found, value = _defaults(env, "com.apple.screensaver", "askForPasswordDelay")
    if found is None:
        return skip("could not run defaults")
    if not found:
        return warn("askForPasswordDelay is not set for this user")
    return ok("askForPasswordDelay = %s" % value) if value.isdigit() and int(value) <= 5 else fail("askForPasswordDelay = %s" % value)
