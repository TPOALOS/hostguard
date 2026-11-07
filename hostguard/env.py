"""The audit environment: read-only file access inside a root, and an allow-listed command runner.

Everything hostguard knows about a machine comes through this class, which keeps audits read-only,
makes `--root` audits of extracted filesystems safe (symlinks cannot escape the root) and lets tests run
against throwaway directory trees.
"""
import os
import subprocess
import sys

MAX_READ = 1024 * 1024
MAX_LIST = 5000
# Read-only inspection tools only. Anything else is refused, even if a check asks for it.
ALLOWED_COMMANDS = frozenset({
    "sysctl", "defaults", "csrutil", "fdesetup", "spctl", "lsof", "ss", "uname",
    "/usr/libexec/ApplicationFirewall/socketfilterfw",
})
COMMAND_TIMEOUT = 5


class PermissionDenied(Exception):
    """A file exists but cannot be read by the current user (usually: run as root for full coverage)."""


class CommandNotAllowed(ValueError):
    pass


class CommandResult:
    def __init__(self, rc, out):
        self.rc, self.out = rc, out


def default_runner(argv):
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=COMMAND_TIMEOUT, shell=False,
                              env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return CommandResult(proc.returncode, (proc.stdout + proc.stderr)[:MAX_READ].decode("utf-8", "replace"))


class Env:
    def __init__(self, root="/", platform=None, runner=None, allow_commands=True, ignore_ownership=False,
                 stat_fn=None, environ=None, is_root=None, username=None):
        self.root = root if root == "/" else os.path.realpath(root)
        self.platform = platform or ("darwin" if sys.platform == "darwin" else "linux")
        self.runner = runner or default_runner
        self.allow_commands = allow_commands and self.root == "/"
        self.ignore_ownership = ignore_ownership
        self.stat_fn = stat_fn or os.stat
        self.environ = dict(os.environ) if environ is None else environ
        self.is_root = (os.geteuid() == 0) if is_root is None and hasattr(os, "geteuid") else bool(is_root)
        self.username = username

    # -- paths ------------------------------------------------------------
    def resolve(self, path, follow_last=True):
        """Resolve `path` as if self.root were the filesystem root (symlinks are re-rooted). None on loops."""
        queue = [p for p in path.split("/") if p]
        resolved, hops = [], 0
        while queue:
            comp = queue.pop(0)
            if comp == ".":
                continue
            if comp == "..":
                if resolved:
                    resolved.pop()
                continue
            candidate = os.path.join(self.root, *resolved, comp)
            if os.path.islink(candidate) and (queue or follow_last):
                hops += 1
                if hops > 40:
                    return None
                try:
                    target = os.readlink(candidate)
                except OSError:
                    return None
                if target.startswith("/"):
                    resolved = []
                queue = [p for p in target.split("/") if p] + queue
                continue
            resolved.append(comp)
        return os.path.join(self.root, *resolved)

    def exists(self, path):
        real = self.resolve(path)
        return bool(real) and os.path.exists(real)

    def is_dir(self, path):
        real = self.resolve(path)
        return bool(real) and os.path.isdir(real)

    def stat(self, path):
        """Return (mode, uid, gid) or None when the path does not exist."""
        real = self.resolve(path)
        if not real:
            return None
        try:
            st = self.stat_fn(real)
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            raise PermissionDenied(path) from exc
        except OSError:
            return None
        return st.st_mode & 0o7777, st.st_uid, st.st_gid

    def read_text(self, path, limit=MAX_READ):
        """File contents, None if missing. Raises PermissionDenied when it exists but is unreadable."""
        real = self.resolve(path)
        if not real or not os.path.isfile(real):
            return None
        try:
            with open(real, "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except PermissionError as exc:
            raise PermissionDenied(path) from exc
        except OSError:
            return None

    def listdir(self, path, limit=MAX_LIST):
        real = self.resolve(path)
        if not real or not os.path.isdir(real):
            return []
        try:
            return sorted(os.listdir(real))[:limit]
        except PermissionError as exc:
            raise PermissionDenied(path) from exc
        except OSError:
            return []

    def walk(self, path, max_depth=6, max_entries=MAX_LIST):
        """Yield (path, mode, is_dir, is_symlink) below `path`, never following symlinks. Bounded."""
        start = self.resolve(path)
        if not start or not os.path.isdir(start):
            return
        count, stack = 0, [(start, path.rstrip("/") or "/", 0)]
        while stack:
            real, shown, depth = stack.pop()
            try:
                entries = sorted(os.scandir(real), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                count += 1
                if count > max_entries:
                    return
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                link, is_dir = e.is_symlink(), e.is_dir(follow_symlinks=False)
                child = (shown.rstrip("/") + "/" + e.name)
                yield child, st.st_mode & 0o7777, is_dir, link
                if is_dir and not link and depth < max_depth:
                    stack.append((e.path, child, depth + 1))

    # -- commands -------------------------------------------------------------
    def run(self, argv):
        """Run an allow-listed read-only command. None when commands are disabled or the tool is missing."""
        if argv[0] not in ALLOWED_COMMANDS:
            raise CommandNotAllowed("command not allowed: %s" % argv[0])
        if not self.allow_commands:
            return None
        return self.runner(list(argv))
