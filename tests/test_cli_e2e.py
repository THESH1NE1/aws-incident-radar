"""End-to-end subprocess tests for the `python -m incident_radar` CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from incident_radar.cli import main as cli_main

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

    def test_reusing_output_dir_resets_default_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "shared"
            first = subprocess.run(
                [sys.executable, "-m", "incident_radar", "run", "--output-dir", str(out_dir)],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(first.returncode, 0, msg=first.stderr)
            second = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "incident_radar",
                    "run",
                    "--no-faults",
                    "--output-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(second.returncode, 0, msg=second.stderr)
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["incidents"]), 0)
            self.assertEqual(report["evaluation"]["tp"], 0)

    def test_malformed_input_returns_clean_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "out"
            # Seed a prior valid DB; malformed input must NOT delete it
            good = subprocess.run(
                [sys.executable, "-m", "incident_radar", "run", "--output-dir", str(out_dir)],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(good.returncode, 0, msg=good.stderr)
            db_file = out_dir / "incident_radar.db"
            self.assertTrue(db_file.exists())
            before_size = db_file.stat().st_size

            bad = tmp_path / "bad.jsonl"
            bad.write_text("[]\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "incident_radar",
                    "run",
                    "--input",
                    str(bad),
                    "--output-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("Error:", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertTrue(db_file.exists())
            self.assertEqual(db_file.stat().st_size, before_size)

    def test_cli_main_in_process_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jsonl_path = tmp_path / "events.jsonl"
            out_dir = tmp_path / "inproc"
            self.assertEqual(
                cli_main(["generate", "--output", str(jsonl_path), "--seed", "42"]),
                0,
            )
            self.assertEqual(
                cli_main(["run", "--input", str(jsonl_path), "--output-dir", str(out_dir)]),
                0,
            )
            self.assertEqual(
                cli_main(["run", "--no-faults", "--output-dir", str(out_dir)]),
                0,
            )
            bad = tmp_path / "bad.jsonl"
            bad.write_text("[]\n", encoding="utf-8")
            self.assertEqual(
                cli_main(["run", "--input", str(bad), "--output-dir", str(out_dir)]),
                2,
            )


if __name__ == "__main__":
    unittest.main()
