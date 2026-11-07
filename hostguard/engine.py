"""Run checks safely: one broken check never stops the audit."""
import time

from . import checks as _checks  # noqa: F401  (importing registers every check)
from .env import CommandNotAllowed, PermissionDenied
from .model import ERROR, REGISTRY, SKIP, Outcome, skip


class Result:
    def __init__(self, check, outcome, ms):
        self.check, self.outcome, self.ms = check, outcome, ms

    def to_dict(self):
        c = self.check
        return {"id": c.id, "title": c.title, "category": c.category, "severity": c.severity, "status": self.outcome.status,
                "evidence": self.outcome.evidence, "why": c.why, "fix": c.fix}


def select(only=(), skip_ids=(), categories=(), min_severity=None):
    from .model import SEVERITIES
    unknown = [i for i in list(only) + list(skip_ids) if i not in REGISTRY]
    if unknown:
        raise KeyError("unknown check id(s): %s" % ", ".join(unknown))
    out = []
    for cid in sorted(REGISTRY):
        c = REGISTRY[cid]
        if only and cid not in only or cid in skip_ids:
            continue
        if categories and c.category.lower() not in [x.lower() for x in categories]:
            continue
        if min_severity and SEVERITIES.index(c.severity) > SEVERITIES.index(min_severity):
            continue
        out.append(c)
    return out


def run_checks(env, checks=None):
    results = []
    for chk in (checks if checks is not None else select()):
        start = time.monotonic()
        if env.platform not in chk.platforms:
            outcome = skip("not applicable on %s" % env.platform)
        else:
            try:
                outcome = chk.fn(env)
                if not isinstance(outcome, Outcome):
                    raise TypeError("check returned %r" % type(outcome).__name__)
            except PermissionDenied as exc:
                outcome = skip("permission denied reading %s (run as root for full coverage)" % exc)
            except CommandNotAllowed as exc:
                outcome = Outcome(ERROR, str(exc))
            except Exception as exc:  # a faulty check must not hide all the others
                outcome = Outcome(ERROR, "internal error: %s: %s" % (type(exc).__name__, exc))
        results.append(Result(chk, outcome, (time.monotonic() - start) * 1000))
    return results
