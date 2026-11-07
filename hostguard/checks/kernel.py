"""Kernel hardening through /proc/sys and boot parameters (Linux)."""
from ..model import check, fail, ok, skip
from .common import sysctl_check

sysctl_check("HG-KRN-001", "kernel.randomize_va_space", lambda v: v == 2, "2", "Address space layout randomization is fully enabled", "HIGH",
             "ASLR makes memory-corruption exploits much harder.", "sysctl -w kernel.randomize_va_space=2")
sysctl_check("HG-KRN-002", "kernel.kptr_restrict", lambda v: v >= 1, "1 or 2", "Kernel pointers are hidden from users", "MEDIUM",
             "Leaked kernel addresses help local exploits.", "sysctl -w kernel.kptr_restrict=2")
sysctl_check("HG-KRN-003", "kernel.dmesg_restrict", lambda v: v == 1, "1", "dmesg is restricted to privileged users", "LOW",
             "The kernel log can reveal addresses and hardware details.", "sysctl -w kernel.dmesg_restrict=1")
sysctl_check("HG-KRN-004", "kernel.yama.ptrace_scope", lambda v: v >= 1, "1 or higher", "Processes cannot ptrace unrelated processes", "MEDIUM",
             "Unrestricted ptrace lets one compromised process read the memory of another.", "sysctl -w kernel.yama.ptrace_scope=1")
sysctl_check("HG-KRN-005", "fs.protected_hardlinks", lambda v: v == 1, "1", "Hard-link protection is on", "MEDIUM",
             "Prevents hard-link based privilege escalation in shared directories.", "sysctl -w fs.protected_hardlinks=1")
sysctl_check("HG-KRN-006", "fs.protected_symlinks", lambda v: v == 1, "1", "Symlink protection is on", "MEDIUM",
             "Prevents symlink attacks in sticky directories such as /tmp.", "sysctl -w fs.protected_symlinks=1")
sysctl_check("HG-KRN-007", "fs.suid_dumpable", lambda v: v == 0, "0", "Privileged programs do not dump core", "MEDIUM",
             "Core dumps of setuid programs can contain secrets.", "sysctl -w fs.suid_dumpable=0")
sysctl_check("HG-KRN-008", "kernel.unprivileged_bpf_disabled", lambda v: v >= 1, "1 or 2", "Unprivileged BPF is disabled", "LOW",
             "Unprivileged BPF has been a repeated source of kernel exploits.", "sysctl -w kernel.unprivileged_bpf_disabled=1")
sysctl_check("HG-KRN-009", "kernel.sysrq", lambda v: v == 0, "0", "The magic SysRq key is disabled", "LOW",
             "SysRq gives console users powers such as killing processes or rebooting.", "sysctl -w kernel.sysrq=0")


@check("HG-KRN-010", "CPU vulnerability mitigations are not disabled", "Kernel", "HIGH",
       "mitigations=off removes protection against Spectre/Meltdown-class attacks.", "Remove mitigations=off and nosmep/nosmap/nopti from the kernel command line.", ("linux",))
def _cmdline(env):
    text = env.read_text("/proc/cmdline")
    if text is None:
        return skip("/proc/cmdline is not available")
    bad = [t for t in text.split() if t in ("mitigations=off", "nosmep", "nosmap", "nopti", "nokaslr", "pti=off", "spectre_v2=off")]
    return fail("insecure boot options: %s" % " ".join(bad)) if bad else ok("no mitigation-disabling options")
