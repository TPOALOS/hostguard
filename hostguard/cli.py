"""Command line interface."""
import argparse
import json
import os
import sys

from . import __version__, diff, engine, report
from .env import Env
from .model import REGISTRY, SEVERITIES

COMMANDS = ("audit", "list", "explain", "diff")


def build_parser():
    ap = argparse.ArgumentParser(prog="hostguard", description="Read-only hardening auditor for Linux and macOS. Never changes your system.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("audit", help="audit this machine (default command)")
    p.add_argument("--root", default="/", help="audit an extracted filesystem instead of the live machine (read-only, symlinks stay inside)")
    p.add_argument("--platform", choices=("linux", "darwin"), help="platform of the target (default: this machine, or linux with --root)")
    p.add_argument("--format", choices=("text", "json", "html", "md"), default="text")
    p.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    p.add_argument("--only", action="append", default=[], metavar="ID", help="run only this check (repeatable)")
    p.add_argument("--skip", action="append", default=[], metavar="ID", help="skip this check (repeatable)")
    p.add_argument("--category", action="append", default=[], help="run only this category (repeatable)")
    p.add_argument("--min-severity", choices=SEVERITIES, help="only run checks at or above this severity")
    p.add_argument("--fail-under", type=int, metavar="SCORE", help="exit 1 when the score is below SCORE (for CI)")
    p.add_argument("--fail-on", choices=("high", "medium", "low"), help="exit 1 when any check at or above this severity fails")
    p.add_argument("--no-commands", action="store_true", help="never run external tools (file-based checks only)")
    p.add_argument("--ignore-ownership", action="store_true", help="skip file-owner checks (for filesystems extracted as a normal user)")
    p.add_argument("--show-passed", action="store_true", help="list passed checks in text output")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("--include-hostname", action="store_true", help="put the hostname in the report (omitted by default)")

    p = sub.add_parser("list", help="list all checks")
    p.add_argument("--category")
    p.add_argument("--platform", choices=("linux", "darwin"))
    p = sub.add_parser("explain", help="explain one check")
    p.add_argument("id")
    p = sub.add_parser("diff", help="compare two JSON reports")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--format", choices=("text", "json"), default="text")
    return ap


def run_audit(args, out):
    if not os.path.isdir(args.root):
        raise ValueError("--root %s is not a directory" % args.root)
    if args.root != "/" and not os.path.isdir(os.path.join(args.root, "etc")):
        sys.stderr.write("hostguard: warning: %s has no etc/ directory; is it the root of an extracted filesystem? "
                         "Most checks will be skipped.\n" % args.root)
    platform = args.platform or (None if args.root == "/" else "linux")
    env = Env(root=args.root, platform=platform, allow_commands=not args.no_commands, ignore_ownership=args.ignore_ownership)
    checks = engine.select(args.only, args.skip, args.category, args.min_severity)
    if not checks:
        raise ValueError("no checks selected")
    rep = report.build_report(env, engine.run_checks(env, checks), include_hostname=args.include_hostname)
    color = args.color == "always" or (args.color == "auto" and out.isatty() and not args.output)
    text = {"text": lambda: report.render_text(rep, color, args.show_passed), "json": lambda: report.render_json(rep),
            "html": lambda: report.render_html(rep), "md": lambda: report.render_markdown(rep)}[args.format]()
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        out.write("hostguard: report written to %s (score %s, grade %s)\n" % (args.output, rep["score"], rep["grade"]))
    else:
        out.write(text + "\n")
    if args.fail_under is not None and rep["score"] is not None and rep["score"] < args.fail_under:
        sys.stderr.write("hostguard: score %d is below --fail-under %d\n" % (rep["score"], args.fail_under))
        return 1
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on.upper())
        if any(r["status"] == "fail" and SEVERITIES.index(r["severity"]) <= limit for r in rep["results"]):
            sys.stderr.write("hostguard: at least one %s-or-higher check failed (--fail-on)\n" % args.fail_on)
            return 1
    return 0


def run(argv=None, out=None):
    out = out or sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "audit")
    args = build_parser().parse_args(argv)
    if args.cmd == "audit":
        return run_audit(args, out)
    if args.cmd == "list":
        for cid in sorted(REGISTRY):
            c = REGISTRY[cid]
            if (args.category and c.category.lower() != args.category.lower()) or (args.platform and args.platform not in c.platforms):
                continue
            out.write("%-11s %-6s %-9s %-14s %s\n" % (c.id, c.severity, c.category, "/".join(c.platforms), c.title))
        return 0
    if args.cmd == "explain":
        c = REGISTRY.get(args.id.upper())
        if not c:
            raise KeyError("unknown check id: %s" % args.id)
        out.write("%s  %s\nCategory : %s\nSeverity : %s\nPlatforms: %s\n\nWhy it matters:\n  %s\n\nHow to fix:\n  %s\n" % (
            c.id, c.title, c.category, c.severity, ", ".join(c.platforms), c.why, c.fix))
        return 0
    if args.cmd == "diff":
        reports = []
        for path in (args.old, args.new):
            with open(path, encoding="utf-8") as fh:
                try:
                    data = json.load(fh)
                except ValueError as exc:
                    raise ValueError("%s is not valid JSON (%s); diff needs two reports written with --format json" % (path, exc))
            if not isinstance(data, dict) or "results" not in data:
                raise ValueError("%s is not a hostguard JSON report" % path)
            reports.append(data)
        d = diff.diff_reports(*reports)
        out.write((json.dumps(d, indent=2) if args.format == "json" else diff.render_diff(d)) + "\n")
        return 1 if diff.regressed(d) else 0
    return 0


def main(argv=None, out=None):
    try:
        return run(argv, out)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        sys.stderr.write("hostguard: error: %s\n" % (exc.args[0] if isinstance(exc, KeyError) and exc.args else exc))
        return 2
