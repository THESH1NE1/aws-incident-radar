"""Tests for RCA grouping, least-privilege snippets, and self-contained reports."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from incident_radar.detector import detect_anomalies
from incident_radar.generator import generate_telemetry
from incident_radar.pipeline import run_medallion_pipeline
from incident_radar.rca import build_incidents
from incident_radar.reporter import write_reports


class TestRcaAndReporter(unittest.TestCase):
    def test_incidents_and_report_outputs(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            db_path = out_dir / "radar.db"
            windows, stats = run_medallion_pipeline(events, db_path)
            alerts, evaluation = detect_anomalies(windows)
            incidents = build_incidents(windows, alerts, db_path)

            self.assertEqual([i.incident_id for i in incidents], ["INC-001", "INC-002", "INC-003"])
            self.assertEqual(
                [i.scenario for i in incidents],
                [
                    "iam_kms_s3_access_denied",
                    "lambda_timeout_throttle",
                    "api_burst_cost_anomaly",
                ],
            )
            for inc in incidents:
                self.assertGreater(len(inc.evidence_events), 0)
                self.assertTrue(inc.runbook_path.startswith("docs/runbooks/"))
                self.assertIsNotNone(inc.iam_kms_policy_snippet)

            # Verify least-privilege KMS condition on INC-001 (no wildcard *)
            kms_stmt = [
                s
                for s in incidents[0].iam_kms_policy_snippet["Statement"]  # type: ignore[index]
                if "kms:GenerateDataKey" in s["Action"]
            ][0]
            self.assertIn("kms:ViaService", kms_stmt["Condition"]["StringEquals"])
            self.assertNotIn("*", kms_stmt["Resource"])

            paths = write_reports(
                output_dir=out_dir,
                metadata={"mode": "fault_injected", "seed": 42, "runtime_ms": 12.3},
                stats=stats,
                windows=windows,
                alerts=alerts,
                evaluation=evaluation,
                incidents=incidents,
            )
            self.assertTrue(paths["json"].exists())
            self.assertTrue(paths["markdown"].exists())
            self.assertTrue(paths["html"].exists())

            parsed = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(len(parsed["incidents"]), 3)

            md_text = paths["markdown"].read_text(encoding="utf-8")
            self.assertIn("INC-001", md_text)
            self.assertIn("kms:ViaService", md_text)

            html_text = paths["html"].read_text(encoding="utf-8")
            self.assertIn("<svg", html_text)
            self.assertNotIn("http://", html_text)
            self.assertNotIn("https://", html_text)

    def test_rca_uses_observed_evidence_and_escapes_markdown(self) -> None:
        raw = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        custom_events = [
            replace(
                ev,
                source_ip="203.0.113.9",
                principal_arn="arn:aws:iam::999988887777:role/custom-worker",
                resource_arn=ev.resource_arn + "<script>|pipe"
                if ev.fault_scenario == "api_burst_cost_anomaly"
                else ev.resource_arn,
            )
            if ev.fault_scenario == "api_burst_cost_anomaly"
            else ev
            for ev in raw
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "custom"
            db_path = out_dir / "radar.db"
            windows, stats = run_medallion_pipeline(custom_events, db_path)
            alerts, evaluation = detect_anomalies(windows)
            incidents = build_incidents(windows, alerts, db_path)
            api_inc = [i for i in incidents if i.scenario == "api_burst_cost_anomaly"][0]
            self.assertIn("203.0.113.9", api_inc.root_cause_summary)
            self.assertIn("custom-worker", api_inc.root_cause_summary)
            self.assertNotIn("198.51.100.77", api_inc.root_cause_summary)
            self.assertNotIn("partner-sync-client", api_inc.root_cause_summary)
            self.assertIn("Template hypothesis", api_inc.root_cause_summary)

            paths = write_reports(
                output_dir=out_dir,
                metadata={"mode": "custom", "seed": 42, "runtime_ms": 10.0},
                stats=stats,
                windows=windows,
                alerts=alerts,
                evaluation=evaluation,
                incidents=incidents,
            )
            md_text = paths["markdown"].read_text(encoding="utf-8")
            self.assertNotIn("<script>", md_text)
            self.assertIn("&lt;script&gt;", md_text)
            self.assertIn("\\|pipe", md_text)


if __name__ == "__main__":
    unittest.main()
