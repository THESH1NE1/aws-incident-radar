"""Tests for deterministic telemetry generation and JSONL round-trip."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from incident_radar.generator import (
    FAULT_WINDOWS,
    generate_telemetry,
    read_events_jsonl,
    write_events_jsonl,
)
from incident_radar.models import TelemetryEvent


class TestGenerator(unittest.TestCase):
    def test_seed_determinism(self) -> None:
        first = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        second = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        self.assertEqual(first, second)
        self.assertEqual(len({e.event_id for e in first}), len(first))

    def test_different_seeds_produce_distinct_ids(self) -> None:
        a = generate_telemetry(seed=42, num_windows=24, inject_faults=False)
        b = generate_telemetry(seed=99, num_windows=24, inject_faults=False)
        self.assertNotEqual(a[0].event_id, b[0].event_id)

    def test_pure_baseline_has_no_injected_faults(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=False)
        self.assertEqual({e.window_index for e in events}, set(range(72)))
        self.assertTrue(all(not e.is_injected_fault for e in events))
        self.assertTrue(all(e.fault_scenario is None for e in events))

    def test_fault_injection_covers_all_three_scenarios(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        scenarios = {e.fault_scenario for e in events if e.is_injected_fault}
        self.assertEqual(scenarios, set(FAULT_WINDOWS.keys()))

        # Ensure warmup windows (0..11) contain zero injected faults
        warmup_faults = [e for e in events if e.window_index < 12 and e.is_injected_fault]
        self.assertEqual(warmup_faults, [])

    def test_jsonl_round_trip(self) -> None:
        events = generate_telemetry(seed=7, num_windows=24, inject_faults=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "telemetry.jsonl"
            write_events_jsonl(events, path)
            loaded = read_events_jsonl(path)
        self.assertEqual(loaded, events)

    def test_invalid_window_count_raises(self) -> None:
        with self.assertRaises(ValueError):
            generate_telemetry(seed=42, num_windows=0)

    def test_malformed_jsonl_and_strict_types(self) -> None:
        base = generate_telemetry(seed=1, num_windows=12, inject_faults=False)[0].to_dict()
        # String "false" must parse as False, not True
        base_str_bool = dict(base, is_injected_fault="false")
        self.assertFalse(TelemetryEvent.from_dict(base_str_bool).is_injected_fault)

        bad_payloads = [
            "[]",
            json.dumps({**base, "latency_ms": float("inf")}),
            json.dumps({**base, "estimated_cost_usd": float("nan")}),
            json.dumps({**base, "status_code": float("inf")}),
            json.dumps({**base, "window_index": 1e309}),
            json.dumps({**base, "window_index": 10**30}),
            json.dumps({k: v for k, v in base.items() if k != "event_id"}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, line in enumerate(bad_payloads, start=1):
                path = Path(tmp) / f"bad-{idx}.jsonl"
                path.write_text(line + "\n", encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    read_events_jsonl(path)
                self.assertIn(":1:", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
