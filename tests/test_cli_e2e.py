"""End-to-end subprocess tests for the `python -m incident_radar` CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCliE2E(unittest.TestCase):
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        return env

    def test_generate_and_run_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jsonl_path = tmp_path / "telemetry.jsonl"
            out_dir = tmp_path / "reports"

            gen_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "incident_radar",
                    "generate",
                    "--output",
                    str(jsonl_path),
                    "--seed",
                    "42",
                ],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen_proc.returncode, 0, msg=gen_proc.stderr)
            self.assertTrue(jsonl_path.exists())

            run_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "incident_radar",
                    "run",
                    "--input",
                    str(jsonl_path),
                    "--output-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_proc.returncode, 0, msg=run_proc.stderr)

            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["incidents"]), 3)
            self.assertGreaterEqual(report["evaluation"]["f1"], 0.90)

    def test_run_baseline_no_faults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "baseline"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "incident_radar",
                    "run",
                    "--no-faults",
                    "--output-dir",
                    str(out_dir),
                    "--seed",
                    "42",
                ],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["incidents"]), 0)
            self.assertEqual(report["evaluation"]["fp"], 0)


if __name__ == "__main__":
    unittest.main()
