"""Exercise the bounded Browser component runner with tiny subprocess suites."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import hygiene

ROOT = Path(__file__).resolve().parents[1]


class ParallelUnittestRunnerTests(unittest.TestCase):
    def run_fixture(
        self, sources: dict[str, str], workers: int
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "tools"
            tests = root / "tests"
            tools.mkdir()
            tests.mkdir()
            runner = tools / "parallel_unittest.py"
            shutil.copyfile(ROOT / "tools" / runner.name, runner)
            for module, source in sources.items():
                (tests / f"test_{module}.py").write_text(source)
            return subprocess.run(
                [sys.executable, str(runner), "--workers", str(workers)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

    def test_isolation_and_count_parity_in_serial_and_parallel(self) -> None:
        sources = {
            "first": (
                "import os, unittest\n"
                "class First(unittest.TestCase):\n"
                "    def test_mutate_child(self):\n"
                "        os.environ['BROWSER_RUNNER_TEST_CANARY'] = 'local'\n"
                "    @unittest.skip('synthetic')\n"
                "    def test_skip(self):\n"
                "        self.fail('must skip')\n"
            ),
            "second": (
                "import os, unittest\n"
                "class Second(unittest.TestCase):\n"
                "    def test_no_child_mutation(self):\n"
                "        self.assertNotIn('BROWSER_RUNNER_TEST_CANARY', os.environ)\n"
            ),
        }
        for workers in (1, 2):
            with self.subTest(workers=workers):
                result = self.run_fixture(sources, workers)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertIn("test_first: 2/2 tests", result.stdout)
                self.assertIn("test_second: 1/1 tests", result.stdout)
                self.assertIn("Ran 3 tests", result.stdout)
                self.assertIn("OK (skipped=1)", result.stdout)

    def test_incomplete_inventory_and_module_failure_stop_suite(self) -> None:
        good = "import unittest\nclass Case(unittest.TestCase):\n    def test_ok(self): pass\n"
        incomplete = self.run_fixture({"okay": good, "uncollected": "# no tests\n"}, 2)
        self.assertEqual(incomplete.returncode, 1)
        self.assertIn("incomplete or duplicate test discovery", incomplete.stderr)
        self.assertNotIn("Ran ", incomplete.stdout)
        failed = self.run_fixture(
            {"okay": good, "bad": good.replace("pass", "self.fail('synthetic')")},
            2,
        )
        self.assertEqual(failed.returncode, 1)
        self.assertIn("FAILED_MODULE=test_bad", failed.stderr)
        self.assertIn("FAILED: 1/2 discovered tests completed", failed.stderr)
        self.assertNotIn("Ran ", failed.stdout)

    def test_hygiene_receipt_retains_both_failures_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tools").mkdir()
            (root / "tests").mkdir()
            runner = "tools/parallel_unittest.py"
            shutil.copyfile(ROOT / runner, root / runner)
            (root / "tests" / "test_sample.py").write_text(
                "import unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_a(self): self.fail('SMALL_TRACEBACK_CANARY')\n"
                "    def test_z(self): self.fail('LARGE_TRACEBACK_CANARY' * 3000)\n"
            )
            for command in (
                ["init", "-q"],
                ["add", "tests"],
                [
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-qm",
                    "fixture",
                ],
            ):
                subprocess.run(
                    ["git", *command], cwd=root, check=True, capture_output=True
                )
            entry = {
                "id": "python-tests",
                "command": ["python3", runner, "--workers", "2"],
                "timeout_seconds": 15,
            }
            receipt = hygiene.run_entry(root, entry)
            self.assertEqual(receipt["status"], "failed")
            self.assertEqual(receipt["exit_code"], 1)
            self.assertEqual(
                receipt["reported_unittest_cases"],
                ["test_sample.Sample.test_a", "test_sample.Sample.test_z"],
            )
            self.assertEqual(receipt["test_summary"], "unavailable")
            self.assertNotIn("TRACEBACK_CANARY", str(receipt))

    def test_failure_header_count_is_bounded(self) -> None:
        source = "import unittest\nclass Many(unittest.TestCase):\n" + "".join(
            f"    def test_{index:02d}(self): self.fail('RAW_TRACEBACK_CANARY')\n"
            for index in range(15)
        )
        result = self.run_fixture({"many": source}, 2)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count("FAIL: "), 12)
        self.assertIn("additional unittest failure identifiers omitted", result.stderr)
        self.assertNotIn("RAW_TRACEBACK_CANARY", result.stderr)

    def test_worker_limit_is_enforced(self) -> None:
        result = self.run_fixture({}, 3)
        self.assertEqual(result.returncode, 2)
        self.assertIn("workers must be between one and two", result.stderr)
