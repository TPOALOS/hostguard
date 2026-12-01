# Changelog

## 1.0.1

- Published to PyPI.
- Packaging: SPDX licence metadata (`license = "MIT"`), which setuptools will require from February 2027.

## 1.0.0

First release.

- 76 read-only checks across SSH, accounts, files, network, kernel, services, updates, logging and macOS.
- Weighted score (0-100) with grade, per-category scores and a prioritized "fix first" list.
- Text, JSON, Markdown and self-contained HTML reports (no JavaScript).
- `diff` to compare two JSON reports and catch regressions; `--fail-under` and `--fail-on` for CI.
- `--root` to audit an extracted filesystem or container image offline; symlinks cannot escape the root.
- Allow-listed read-only commands only; `--no-commands` for file-based checks only.
- 100+ automated tests against fake root filesystems.
