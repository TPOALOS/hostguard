"""Compare two JSON reports: which checks started failing, which got fixed, how the score moved."""
from .model import FAIL, PASS


def diff_reports(old, new):
    o = {r["id"]: r for r in old["results"]}
    n = {r["id"]: r for r in new["results"]}
    regressions = [n[i] for i in sorted(n) if i in o and o[i]["status"] != FAIL and n[i]["status"] == FAIL]
    fixed = [n[i] for i in sorted(n) if i in o and o[i]["status"] == FAIL and n[i]["status"] == PASS]
    new_fail = [n[i] for i in sorted(n) if i not in o and n[i]["status"] == FAIL]
    delta = None if old["score"] is None or new["score"] is None else new["score"] - old["score"]
    return {"score_old": old["score"], "score_new": new["score"], "score_change": delta, "regressions": regressions + new_fail,
            "fixed": fixed, "still_failing": sum(1 for i in n if i in o and o[i]["status"] == FAIL and n[i]["status"] == FAIL)}


def regressed(d):
    return bool(d["regressions"]) or (d["score_change"] is not None and d["score_change"] < 0)


def render_diff(d):
    ch = "n/a" if d["score_change"] is None else "%+d" % d["score_change"]
    out = ["Score: %s -> %s (%s)" % (d["score_old"], d["score_new"], ch)]
    out += ["  NEW FAILURE [%s] %s %s: %s" % (r["severity"], r["id"], r["title"], r["evidence"]) for r in d["regressions"]]
    out += ["  fixed       [%s] %s %s" % (r["severity"], r["id"], r["title"]) for r in d["fixed"]]
    out.append("  still failing: %d" % d["still_failing"])
    return "\n".join(out)
