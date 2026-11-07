"""Regenerate docs/CHECKS.md from the check registry:  python3 scripts/gen_checks_doc.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from hostguard import checks  # noqa: E402,F401
from hostguard.model import CATEGORIES, REGISTRY  # noqa: E402


def render():
    lines = ["# Check reference", "", "Generated from the code by `scripts/gen_checks_doc.py`. Every check is read-only.", ""]
    for cat in CATEGORIES:
        items = [c for _i, c in sorted(REGISTRY.items()) if c.category == cat]
        lines += ["## %s (%d)" % (cat, len(items)), "", "| ID | Severity | Platforms | Check |", "|---|---|---|---|"]
        lines += ["| `%s` | %s | %s | %s |" % (c.id, c.severity, "/".join(c.platforms), c.title) for c in items]
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "CHECKS.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render())
    print("wrote", os.path.normpath(path))
