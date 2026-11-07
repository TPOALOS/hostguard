import importlib.util
import os
import re
import unittest

import hostguard
from hostguard.model import REGISTRY

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class ProjectConsistencyTests(unittest.TestCase):
    def test_version_matches_pyproject_and_changelog(self):
        version = re.search(r'^version = "([^"]+)"', read("pyproject.toml"), re.M).group(1)
        self.assertEqual(version, hostguard.__version__)
        self.assertIn("## " + version, read("CHANGELOG.md"))

    def test_console_script_target_exists(self):
        target = re.search(r'^hostguard = "([^"]+)"', read("pyproject.toml"), re.M).group(1)
        module, func = target.split(":")
        self.assertTrue(callable(getattr(__import__(module, fromlist=[func]), func)))

    def test_packages_listed_in_pyproject_exist(self):
        listed = re.search(r"packages = \[([^\]]+)\]", read("pyproject.toml")).group(1)
        for name in re.findall(r'"([^"]+)"', listed):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, *name.split("."), "__init__.py")), name)

    def test_checks_reference_is_up_to_date(self):
        spec = importlib.util.spec_from_file_location("gen_checks_doc", os.path.join(ROOT, "scripts", "gen_checks_doc.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(read("docs", "CHECKS.md"), mod.render(), "run: python3 scripts/gen_checks_doc.py")
        for cid in REGISTRY:
            self.assertIn(cid, read("docs", "CHECKS.md"))

    def test_readme_check_count_is_accurate(self):
        self.assertIn("%d checks" % len(REGISTRY), read("README.md"))

    def test_workflow_follows_our_own_hardening_advice(self):
        wf = read(".github", "workflows", "tests.yml")
        self.assertIn("permissions:\n  contents: read", wf)
        for line in re.findall(r"uses: (\S+)", wf):
            self.assertRegex(line, r"@[0-9a-f]{40}$", "actions must be pinned to a full commit SHA")
        self.assertNotIn("pull_request_target", wf)

    def test_sample_report_is_synthetic_and_script_free(self):
        page = read("docs", "sample-report.html")
        self.assertNotIn("<script", page.lower())
        self.assertIn("hostguard report", page)
        for private in (os.path.expanduser("~"), "/Users/", "/private/var/", "/tmp/tmp"):     # paths of the machine that built it
            self.assertFalse(private in page, "sample report leaks a local path: %s" % private)

    def test_no_dependencies_are_declared(self):
        self.assertNotIn("dependencies", read("pyproject.toml").replace("no dependencies", ""))


if __name__ == "__main__":
    unittest.main()
