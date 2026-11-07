import os
import tempfile

from hostguard import engine
from hostguard.env import CommandResult, Env
from hostguard.model import REGISTRY


class Rootfs:
    """A throwaway directory used as an audit root."""

    def __init__(self, testcase):
        self._tmp = tempfile.TemporaryDirectory()
        testcase.addCleanup(self._tmp.cleanup)
        self.path = os.path.realpath(self._tmp.name)

    def real(self, path):
        return os.path.join(self.path, path.lstrip("/"))

    def mkdir(self, path, mode=0o755):
        os.makedirs(self.real(path), exist_ok=True)
        os.chmod(self.real(path), mode)
        return self

    def write(self, path, text="", mode=0o644):
        os.makedirs(os.path.dirname(self.real(path)), exist_ok=True)
        with open(self.real(path), "w") as fh:
            fh.write(text)
        os.chmod(self.real(path), mode)
        return self

    def symlink(self, link, target):
        os.makedirs(os.path.dirname(self.real(link)), exist_ok=True)
        os.symlink(target, self.real(link))
        return self

    def env(self, **kw):
        base = dict(platform="linux", ignore_ownership=True, environ={"PATH": "/usr/bin:/bin"}, is_root=False)
        base.update(kw)
        return Env(root=self.path, **base)


class FakeRunner:
    """Maps argv tuples to canned (rc, output); records every call."""

    def __init__(self, table=None):
        self.table, self.calls = table or {}, []

    def __call__(self, argv):
        self.calls.append(tuple(argv))
        hit = self.table.get(tuple(argv))
        return None if hit is None else CommandResult(*hit)


def live_env(runner, **kw):
    """An Env that pretends to be the live machine (root '/') but uses the fake runner for commands."""
    env = Env(root="/", runner=runner, **kw)
    return env


def run_check(cid, env):
    """Run one check through the engine and return (status, evidence)."""
    [result] = engine.run_checks(env, [REGISTRY[cid]])
    return result.outcome.status, result.outcome.evidence
