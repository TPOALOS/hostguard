"""Core types: statuses, severities, outcomes and the check registry."""
PASS, FAIL, WARN, SKIP, ERROR = "pass", "fail", "warn", "skip", "error"
SEVERITIES = ("HIGH", "MEDIUM", "LOW")
WEIGHT = {"HIGH": 5, "MEDIUM": 3, "LOW": 1}
CATEGORIES = ("SSH", "Accounts", "Files", "Network", "Kernel", "Services", "Updates", "Logging", "macOS")
PLATFORMS = ("linux", "darwin")
MAX_EVIDENCE = 300


class Outcome:
    def __init__(self, status, evidence=""):
        self.status = status
        evidence = " ".join(str(evidence).split())
        self.evidence = evidence if len(evidence) <= MAX_EVIDENCE else evidence[:MAX_EVIDENCE - 3] + "..."


def ok(evidence=""):
    return Outcome(PASS, evidence)


def fail(evidence=""):
    return Outcome(FAIL, evidence)


def warn(evidence=""):
    return Outcome(WARN, evidence)


def skip(reason=""):
    return Outcome(SKIP, reason)


class Check:
    def __init__(self, cid, title, category, severity, why, fix, platforms, fn):
        self.id, self.title, self.category, self.severity = cid, title, category, severity
        self.why, self.fix, self.platforms, self.fn = why, fix, tuple(platforms), fn

    def to_dict(self):
        return {"id": self.id, "title": self.title, "category": self.category, "severity": self.severity,
                "platforms": list(self.platforms), "why": self.why, "fix": self.fix}


REGISTRY = {}


def check(cid, title, category, severity, why, fix, platforms=PLATFORMS):
    """Decorator registering a check function fn(env) -> Outcome."""
    def wrap(fn):
        if cid in REGISTRY:
            raise ValueError("duplicate check id %s" % cid)
        if severity not in SEVERITIES or category not in CATEGORIES:
            raise ValueError("bad severity/category for %s" % cid)
        REGISTRY[cid] = Check(cid, title, category, severity, why, fix, platforms, fn)
        return fn
    return wrap
