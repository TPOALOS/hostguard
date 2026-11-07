"""Score and grade: weighted share of passed checks. Skipped and errored checks do not count."""
from .model import ERROR, FAIL, PASS, SKIP, WARN, WEIGHT


def score(results):
    """results: iterable of (severity, status). Returns int 0-100 or None when nothing was assessed."""
    earned = total = 0.0
    for severity, status in results:
        if status in (SKIP, ERROR):
            continue
        w = WEIGHT[severity]
        total += w
        earned += w if status == PASS else w * 0.5 if status == WARN else 0
    return None if total == 0 else int(round(100 * earned / total))


def grade(points):
    if points is None:
        return "-"
    return "A" if points >= 90 else "B" if points >= 80 else "C" if points >= 70 else "D" if points >= 60 else "F"
