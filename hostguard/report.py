"""Reports: text, JSON, Markdown and a self-contained HTML page (no JavaScript)."""
import collections
import html
import os
import platform as _platform
import socket
import time

from . import __version__
from .model import CATEGORIES, ERROR, FAIL, PASS, SEVERITIES, SKIP, WARN
from .scoring import grade, score

SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
ANSI = {"HIGH": "\033[1;31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "pass": "\033[32m", "dim": "\033[2m", "bold": "\033[1m", "end": "\033[0m"}


def iso(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def build_report(env, results, include_hostname=False, now=None):
    applicable = [r.to_dict() for r in results if env.platform in r.check.platforms]
    total = score((r["severity"], r["status"]) for r in applicable)
    cats = []
    for name in CATEGORIES:
        group = [r for r in applicable if r["category"] == name]
        if group:
            cats.append({"name": name, "score": score((r["severity"], r["status"]) for r in group),
                         "pass": sum(r["status"] == PASS for r in group), "fail": sum(r["status"] == FAIL for r in group),
                         "warn": sum(r["status"] == WARN for r in group), "skip": sum(r["status"] in (SKIP, ERROR) for r in group)})
    counts = collections.Counter(r["status"] for r in applicable)
    system = {"platform": env.platform, "os": _platform.platform(), "kernel": os.uname().release if hasattr(os, "uname") else "",
              "root": env.root, "run_as_root": bool(env.is_root), "commands_enabled": env.allow_commands}
    if include_hostname:
        system["hostname"] = socket.gethostname()
    return {"tool": "hostguard " + __version__, "generated": iso(now), "system": system, "score": total, "grade": grade(total),
            "counts": {k: counts.get(k, 0) for k in (PASS, FAIL, WARN, SKIP, ERROR)},
            "failed_by_severity": {s: sum(1 for r in applicable if r["status"] == FAIL and r["severity"] == s) for s in SEVERITIES},
            "categories": cats, "results": applicable}


def ordered(rows, status):
    return sorted((r for r in rows if r["status"] == status), key=lambda r: (SEV_RANK[r["severity"]], r["id"]))


def _c(color, key, text):
    return "%s%s%s" % (ANSI[key], text, ANSI["end"]) if color else text


def render_text(report, color=False, show_passed=False):
    s, rows = report["system"], report["results"]
    out = [_c(color, "bold", report["tool"]) + "  %s  (root: %s%s)" % (s["platform"], s["root"], ", running as root" if s["run_as_root"] else "")]
    pts = "n/a" if report["score"] is None else "%d/100" % report["score"]
    out.append("Score: %s  grade %s   |   %d passed, %d failed, %d warnings, %d skipped" % (
        pts, report["grade"], report["counts"]["pass"], report["counts"]["fail"], report["counts"]["warn"],
        report["counts"]["skip"] + report["counts"]["error"]))
    out.append("")
    out.append(_c(color, "bold", "Categories"))
    for c in report["categories"]:
        out.append("  %-9s %5s   %d pass, %d fail, %d warn" % (c["name"], "n/a" if c["score"] is None else "%d%%" % c["score"], c["pass"], c["fail"], c["warn"]))
    failed = ordered(rows, FAIL)
    out.append("")
    out.append(_c(color, "bold", "Fix first (%d)" % len(failed)))
    if not failed:
        out.append("  nothing failed")
    for r in failed:
        out.append("  [%s] %s  %s" % (_c(color, r["severity"], "%-6s" % r["severity"]), r["id"], r["title"]))
        out.append("      found: %s" % r["evidence"])
        out.append("      fix:   %s" % r["fix"])
    warned = ordered(rows, WARN)
    if warned:
        out.append("")
        out.append(_c(color, "bold", "Worth a look (%d)" % len(warned)))
        out += ["  %s  %s: %s" % (r["id"], r["title"], r["evidence"]) for r in warned]
    skipped = [r for r in rows if r["status"] in (SKIP, ERROR)]
    if skipped:
        out.append("")
        out.append(_c(color, "dim", "Not assessed (%d): %s" % (len(skipped), "; ".join(sorted({r["evidence"] for r in skipped})[:3]))))
    if show_passed:
        out.append("")
        out.append(_c(color, "bold", "Passed"))
        out += ["  %s  %s" % (_c(color, "pass", r["id"]), r["title"]) for r in rows if r["status"] == PASS]
    return "\n".join(out)


def render_json(report):
    import json
    return json.dumps(report, indent=2)


def render_markdown(report):
    pts = "n/a" if report["score"] is None else "%d/100" % report["score"]
    out = ["# hostguard report", "", "**Score: %s (grade %s)** &middot; %s &middot; %s" % (pts, report["grade"], report["system"]["platform"], report["generated"]), "",
           "| Category | Score | Pass | Fail | Warn |", "|---|---|---|---|---|"]
    out += ["| %s | %s | %d | %d | %d |" % (c["name"], "n/a" if c["score"] is None else "%d%%" % c["score"], c["pass"], c["fail"], c["warn"]) for c in report["categories"]]
    failed = ordered(report["results"], FAIL)
    out += ["", "## Fix first (%d)" % len(failed), ""]
    for r in failed:
        out.append("- **%s** `%s` %s  \n  Found: %s  \n  Fix: %s" % (r["severity"], r["id"], r["title"], r["evidence"], r["fix"]))
    warned = ordered(report["results"], WARN)
    if warned:
        out += ["", "## Worth a look (%d)" % len(warned), ""]
        out += ["- `%s` %s: %s" % (r["id"], r["title"], r["evidence"]) for r in warned]
    return "\n".join(out)


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2128;--muted:#667085;--line:#e4e7ec;--high:#d92d20;--med:#dc6803;--low:#1570ef;--ok:#12b76a;--warn:#f79009}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--fg:#e6edf3;--muted:#8b98a8;--line:#2a313c}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}h1{margin:0 0 4px}h2{margin:32px 0 10px}
.muted{color:var(--muted)}.hero{display:flex;gap:28px;align-items:center;flex-wrap:wrap;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px}
.ring{width:150px;height:150px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--c) calc(var(--p)*1%),var(--line) 0)}
.ring>div{width:112px;height:112px;border-radius:50%;background:var(--card);display:grid;place-items:center;text-align:center}
.ring b{font-size:34px;line-height:1}.ring span{font-size:13px;color:var(--muted)}
.stats{display:flex;gap:10px;flex-wrap:wrap}.stat{border:1px solid var(--line);border-radius:10px;padding:8px 14px;min-width:92px}.stat b{display:block;font-size:22px}
.cat{display:grid;grid-template-columns:110px 1fr 56px;gap:10px;align-items:center;margin:6px 0}.bar{height:10px;border-radius:6px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:10px 0}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:700;color:#fff}.b-HIGH{background:var(--high)}.b-MEDIUM{background:var(--med)}.b-LOW{background:var(--low)}
.s-pass{color:var(--ok)}.s-fail{color:var(--high)}.s-warn{color:var(--warn)}.s-skip,.s-error{color:var(--muted)}
code{font-family:ui-monospace,Menlo,monospace;font-size:13px;background:var(--bg);padding:1px 5px;border-radius:5px}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:10px 0;padding:6px 14px}summary{cursor:pointer;padding:8px 0;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:6px 6px;border-top:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-word}
"""


def render_html(report):
    e = lambda v: html.escape(str(v), quote=True)
    pts = report["score"]
    color = "var(--muted)" if pts is None else "var(--ok)" if pts >= 80 else "var(--warn)" if pts >= 60 else "var(--high)"
    s = report["system"]
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>hostguard report</title>'
           "<style>%s</style></head><body><main>" % CSS,
           "<h1>hostguard report</h1><p class=\"muted\">%s &middot; %s &middot; %s%s</p>" % (
               e(report["tool"]), e(s["platform"]), e(report["generated"]), " &middot; host %s" % e(s["hostname"]) if s.get("hostname") else ""),
           '<div class="hero"><div class="ring" style="--p:%d;--c:%s"><div><div><b>%s</b><br><span>grade %s</span></div></div></div>' % (
               pts or 0, color, "n/a" if pts is None else pts, e(report["grade"])),
           '<div class="stats">']
    for label, key in (("passed", "pass"), ("failed", "fail"), ("warnings", "warn"), ("not assessed", "skip")):
        n = report["counts"][key] + (report["counts"]["error"] if key == "skip" else 0)
        out.append('<div class="stat"><b class="s-%s">%d</b><span class="muted">%s</span></div>' % (key, n, label))
    out.append("</div></div><h2>Categories</h2>")
    for c in report["categories"]:
        v = c["score"]
        out.append('<div class="cat"><span>%s</span><div class="bar"><i style="width:%d%%;background:%s"></i></div><span class="muted">%s</span></div>' % (
            e(c["name"]), v or 0, "var(--ok)" if (v or 0) >= 80 else "var(--warn)" if (v or 0) >= 60 else "var(--high)", "n/a" if v is None else "%d%%" % v))
    failed = ordered(report["results"], FAIL)
    out.append("<h2>Fix first (%d)</h2>" % len(failed))
    if not failed:
        out.append('<p class="muted">Nothing failed.</p>')
    for r in failed:
        out.append('<div class="card"><span class="badge b-%s">%s</span> <b>%s</b> <code>%s</code><br><span class="muted">Found:</span> %s<br>'
                   '<span class="muted">Why it matters:</span> %s<br><span class="muted">Fix:</span> %s</div>' % (
                       e(r["severity"]), e(r["severity"]), e(r["title"]), e(r["id"]), e(r["evidence"]), e(r["why"]), e(r["fix"])))
    warned = ordered(report["results"], WARN)
    if warned:
        out.append("<h2>Worth a look (%d)</h2>" % len(warned))
        out += ['<div class="card"><b>%s</b> <code>%s</code><br><span class="muted">%s</span></div>' % (e(r["title"]), e(r["id"]), e(r["evidence"])) for r in warned]
    out.append("<h2>All checks</h2>")
    for c in report["categories"]:
        rows = [r for r in report["results"] if r["category"] == c["name"]]
        out.append("<details><summary>%s <span class=\"muted\">(%d)</span></summary><table>" % (e(c["name"]), len(rows)))
        out += ['<tr><td class="s-%s">%s</td><td><code>%s</code></td><td>%s</td><td class="muted">%s</td></tr>' % (
            e(r["status"]), e(r["status"]), e(r["id"]), e(r["title"]), e(r["evidence"])) for r in rows]
        out.append("</table></details>")
    out.append('<p class="muted">hostguard only reads settings; it never changes your system. A high score is not a guarantee of security.</p></main></body></html>')
    return "".join(out)
