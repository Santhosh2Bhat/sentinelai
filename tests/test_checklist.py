import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
START = "2026-12-03T10:00:00Z"
END = "2026-12-03T10:05:00Z"


def intrusion(timestamp, sid, counter, *, device="dev-a", result="Block"):
    return {
        "event_type": "intrusion",
        "timestamp": timestamp,
        "device_uuid": device,
        "first_packet_time": timestamp,
        "connection_instance_id": 1,
        "connection_counter": counter,
        "sid": sid,
        "inline_result": result,
    }


def connection_end(event, timestamp):
    return {
        "event_type": "connection_end",
        "timestamp": timestamp,
        "device_uuid": event["device_uuid"],
        "first_packet_time": event["first_packet_time"],
        "connection_instance_id": event["connection_instance_id"],
        "connection_counter": event["connection_counter"],
        "action": "Block",
    }


class ChecklistCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def run_checklist(self, cases, events, *, schema_version="1"):
        checklist = self.directory / "checklist.json"
        checklist.write_text(
            json.dumps({"schema_version": schema_version, "id": "qa-run", "cases": cases}),
            encoding="utf-8",
        )
        export = self.directory / "events.jsonl"
        export.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-m", "sentinelai", "checklist",
             "--checklist", str(checklist), "--file", str(export),
             "--start", START, "--end", END, "--json"],
            cwd=REPO, capture_output=True, text=True, timeout=10,
        )

    def test_mixed_run_uses_exact_selectors_and_retains_source_citations(self):
        at_start = intrusion("2026-12-03T15:30:00+05:30", 101, 2, device="DEV-A")
        cases = [
            {"id": "fresh", "device_uuid": "dev-a", "sid": 101,
             "expected_snort": "block", "expected_connection": "blocked"},
            {"id": "missing", "device_uuid": "dev-a", "sid": 103, "expected_snort": "block"},
            {"id": "mismatch", "device_uuid": "dev-a", "sid": 102, "expected_snort": "block"},
            {"id": "ambiguous", "device_uuid": "dev-a", "sid": 104, "expected_snort": "block"},
        ]
        events = [
            intrusion("2026-12-03T09:59:59Z", 101, 1, result="Drop"),
            at_start,
            connection_end(at_start, "2026-12-03T10:07:00Z"),
            intrusion(END, 101, 3),
            intrusion("2026-12-03T10:01:00Z", 101, 4, device="dev-b"),
            intrusion("2026-12-03T10:01:01Z", 102, 5, result="Would drop"),
            intrusion("2026-12-03T10:02:00Z", 104, 6),
            intrusion("2026-12-03T10:02:01Z", 104, 7),
        ]

        result = self.run_checklist(cases, events)

        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["checklist_id"], "qa-run")
        self.assertIn("window", report)
        self.assertEqual(
            [(case["case_id"], case["status"], case["reason"]) for case in report["cases"]],
            [
                ("fresh", "pass", "checked"),
                ("missing", "inconclusive", "no_intrusion"),
                ("mismatch", "mismatch", "checked"),
                ("ambiguous", "inconclusive", "multiple_intrusions"),
            ],
        )
        fresh, missing, mismatch, ambiguous = report["cases"]
        self.assertIsNotNone(fresh["policy_check"])
        self.assertCountEqual(fresh["evidence"], [
            {"id": "r002", "location": "line 2"},
            {"id": "r003", "location": "line 3"},
        ])
        self.assertIsNone(missing["policy_check"])
        self.assertEqual(missing["evidence"], [])
        self.assertIsNotNone(mismatch["policy_check"])
        self.assertIsNone(ambiguous["policy_check"])
        self.assertCountEqual(ambiguous["evidence"], [
            {"id": "r007", "location": "line 7"},
            {"id": "r008", "location": "line 8"},
        ])

    def test_exit_zero_when_only_requested_observation_passes(self):
        case = {"id": "packet-only", "device_uuid": "dev-a", "sid": 101, "expected_snort": "drop"}

        result = self.run_checklist([case], [intrusion(START, 101, 1, result="Drop")])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["cases"][0]["status"], "pass")

    def test_rejects_invalid_schema_expectations_and_duplicate_cases(self):
        case = {"id": "case-a", "device_uuid": "dev-a", "sid": 101, "expected_snort": "block"}
        no_expectation = {"id": "case-a", "device_uuid": "dev-a", "sid": 101}
        invalid = [
            ("unsupported schema", [case], "2"),
            ("missing expectation", [no_expectation], "1"),
            ("unsupported expectation", [{**case, "expected_snort": "unknown"}], "1"),
            ("duplicate ID", [case, {**case, "sid": 102}], "1"),
            ("duplicate selector", [case, {**case, "id": "case-b", "device_uuid": "DEV-A"}], "1"),
        ]
        for scenario, cases, version in invalid:
            with self.subTest(scenario=scenario):
                result = self.run_checklist(cases, [intrusion(START, 101, 1)], schema_version=version)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.strip())
