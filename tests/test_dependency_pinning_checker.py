import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import dependency_pinning_checker as dpc

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "sample-project")
SHA = "a" * 40


def write(folder, name, text):
    path = os.path.join(folder, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def specs(rep, severity=None):
    return [f["spec"] for f in rep.findings if severity is None or f["severity"] == severity]


class ClassifierTests(unittest.TestCase):
    def test_pep508(self):
        self.assertIsNone(dpc.classify_pep508("django==4.2.11"))
        self.assertIsNone(dpc.classify_pep508('psycopg[binary]==3.1.18 ; python_version >= "3.10"'))
        self.assertIsNone(dpc.classify_pep508(f"lib @ git+https://github.com/x/lib.git@{SHA}"))
        for spec in ("requests>=2", "celery~=5.3", "pyyaml", "numpy==1.*", "lib @ git+https://h/x/lib.git@main"):
            self.assertIsNotNone(dpc.classify_pep508(spec), spec)

    def test_npm(self):
        for spec in ("1.2.3", "=1.2.3", f"github:x/y#{SHA}", "npm:other@2.0.0"):
            self.assertIsNone(dpc.classify_npm(spec), spec)
        cases = {"^1.0.0": "range", "~1.2.0": "range", "1.2": "range", ">=1 <2": "range", "*": "tag",
                 "latest": "tag", "x/y#main": "git", "https://h/p.tgz": "url", "file:../a": "local"}
        for spec, cat in cases.items():
            self.assertEqual(dpc.classify_npm(spec)[0], cat, spec)

    def test_images_and_actions(self):
        digest = "@sha256:" + "b" * 64
        self.assertIsNone(dpc.classify_image("nginx:1.27" + digest))
        self.assertEqual(dpc.classify_image("node")[0], "high")
        self.assertEqual(dpc.classify_image("redis:latest")[0], "high")
        self.assertEqual(dpc.classify_image("registry.example.com:5000/app:1.2")[0], "medium")
        self.assertIsNone(dpc.classify_uses(f"actions/checkout@{SHA}"))
        self.assertIsNone(dpc.classify_uses("./local-action"))
        self.assertEqual(dpc.classify_uses("actions/checkout@v4")[0], "medium")
        self.assertEqual(dpc.classify_uses("org/repo/.github/workflows/b.yml@main")[0], "high")


class ScanTests(unittest.TestCase):
    def test_lock_files_lower_npm_severity(self):
        pkg = '{"dependencies": {"express": "^4.19.2"}}'
        with tempfile.TemporaryDirectory() as d:
            write(d, "package.json", pkg)
            self.assertEqual([f["severity"] for f in dpc.scan(d).findings], ["medium", "high"])
            write(d, "package-lock.json", "{}")
            self.assertEqual([f["severity"] for f in dpc.scan(d).findings], ["low"])

    def test_auto_scans_github_workflows_and_dockerfile_stages(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, ".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@main\n")
            write(d, "Dockerfile", "FROM python:3.12 AS base\nFROM base AS test\nFROM scratch\n")
            rep = dpc.scan(d)
        self.assertEqual(specs(rep), ["uses: actions/checkout@main", "FROM python:3.12"])

    def test_example_project(self):
        rep = dpc.scan(EX, [os.path.join(EX, "ci-workflows")])
        self.assertEqual(len(rep.files), 10)
        high = specs(rep, "high")
        self.assertIn("requests>=2.28", high)
        self.assertIn("FROM node", high)
        self.assertIn('"react": "latest"', high)
        self.assertNotIn("django==4.2.11", specs(rep))
        self.assertFalse(any(f["file"] == "requirements-dev.txt" for f in rep.findings))

    def test_exit_codes(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(dpc.main([EX, "--workflows", os.path.join(EX, "ci-workflows")]), 1)
            with tempfile.TemporaryDirectory() as d:
                write(d, "requirements.txt", "flask==3.0.3 --hash=sha256:" + "c" * 64 + "\n")
                self.assertEqual(dpc.main([d, "--json"]), 0)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(dpc.main([os.path.join(EX, "missing-dir")]), 2)


if __name__ == "__main__":
    unittest.main()
