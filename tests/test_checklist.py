import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinelai.triage import TRIAGE_CHECK_TEXT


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

    def run_checklist(self, cases, events=None, *, schema_version="1"):
        checklist = self.directory / "checklist.json"
        checklist.write_text(
            json.dumps({"schema_version": schema_version, "id": "qa-run", "cases": cases}),
            encoding="utf-8",
        )
        export = self.directory / "events.jsonl"
        if events is not None:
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

    def test_requested_fields_control_next_check_and_citations_for_the_same_export(self):
        alert = intrusion(START, 101, 1, result="Alert")
        blocked = connection_end(alert, "2026-12-03T10:00:02Z")
        allowed = {**blocked, "timestamp": "2026-12-03T10:00:03Z", "action": "Allow"}
        events = [alert, blocked, allowed]
        selector = {"id": "scoped-test", "device_uuid": "dev-a", "sid": 101}
        scenarios = (
            ({"expected_snort": "block"}, "mismatch", "verify_rule_action", ["r001"],
             {"snort_result": "alert_only"}),
            ({"expected_snort": "block", "expected_connection": "blocked"}, "mismatch",
             "compare_end_actions", ["r001", "r002", "r003"],
             {"snort_result": "alert_only", "connection_result": "needs_review"}),
            ({"expected_connection": "blocked"}, "inconclusive", "compare_end_actions",
             ["r001", "r002", "r003"], {"connection_result": "needs_review"}),
        )
        original_export = None
        for index, (expectations, status, check, evidence_ids, observed) in enumerate(scenarios):
            with self.subTest(expectations=expectations):
                result = self.run_checklist([{**selector, **expectations}], events if index == 0 else None)

                self.assertEqual(result.returncode, 1, result.stderr)
                case = json.loads(result.stdout)["cases"][0]
                self.assertEqual(case["status"], status)
                self.assertEqual(case["next_check"], TRIAGE_CHECK_TEXT[check])
                self.assertEqual([item["id"] for item in case["evidence"]], evidence_ids)
                self.assertEqual(
                    {item["field"]: item["observed"] for item in case["policy_check"]["comparisons"]}, observed,
                )
                cited = set(evidence_ids)
                self.assertTrue(all(set(item["evidence_ids"]).issubset(cited)
                                    for item in case["policy_check"]["comparisons"]))
                current_export = (self.directory / "events.jsonl").read_bytes()
                if original_export is None:
                    original_export = current_export
                self.assertEqual(current_export, original_export)
        standalone = subprocess.run(
            [sys.executable, "-m", "sentinelai", "triage", "--file", str(self.directory / "events.jsonl"),
             "--alert", "r001", "--json"], cwd=REPO, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        report = json.loads(standalone.stdout)
        self.assertEqual(report["next_check"], TRIAGE_CHECK_TEXT["compare_end_actions"])
        self.assertEqual(report["connection"]["outcome"], "needs_review")

    def test_snort_only_unknown_inline_result_ignores_missing_connection_identity(self):
        alert = intrusion(START, 101, 1, result="Future Inline Result")
        del alert["connection_instance_id"]
        case = {"id": "packet-only", "device_uuid": "dev-a", "sid": 101, "expected_snort": "block"}

        result = self.run_checklist([case], [alert])

        self.assertEqual(result.returncode, 1, result.stderr)
        checked = json.loads(result.stdout)["cases"][0]
        self.assertEqual(checked["status"], "inconclusive")
        self.assertEqual(checked["next_check"], TRIAGE_CHECK_TEXT["review_inline_result"])
        self.assertEqual([item["id"] for item in checked["evidence"]], ["r001"])
        self.assertEqual(checked["policy_check"]["comparisons"], [{
            "field": "snort_result", "expected": "block", "observed": "unknown",
            "status": "inconclusive", "evidence_ids": ["r001"],
        }])
        standalone = subprocess.run(
            [sys.executable, "-m", "sentinelai", "triage", "--file", str(self.directory / "events.jsonl"),
             "--alert", "r001", "--json"], cwd=REPO, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        report = json.loads(standalone.stdout)
        self.assertEqual(report["next_check"], TRIAGE_CHECK_TEXT["get_connection_identity"])
        self.assertEqual(report["snort_result"], "unknown")
        self.assertEqual(report["connection"]["reason"], "missing_identity")

    def test_connection_only_mismatch_ignores_unrequested_unknown_inline_result(self):
        alert = intrusion(START, 101, 1, result="Future Inline Result")
        allowed = {**connection_end(alert, "2026-12-03T10:00:02Z"), "action": "Allow"}
        selector = {"id": "scoped-test", "device_uuid": "dev-a", "sid": 101}
        scenarios = (
            ({"expected_connection": "blocked"}, "mismatch", "review_cited_records", ["r001", "r002"],
             {"connection_result": "allowed"}),
            ({"expected_snort": "block"}, "inconclusive", "review_inline_result", ["r001"],
             {"snort_result": "unknown"}),
        )
        original_export = None
        for index, (expectations, status, check, evidence_ids, observed) in enumerate(scenarios):
            with self.subTest(expectations=expectations):
                result = self.run_checklist(
                    [{**selector, **expectations}], [alert, allowed] if index == 0 else None,
                )

                self.assertEqual(result.returncode, 1, result.stderr)
                case = json.loads(result.stdout)["cases"][0]
                self.assertEqual(case["status"], status)
                self.assertEqual(case["next_check"], TRIAGE_CHECK_TEXT[check])
                self.assertEqual([item["id"] for item in case["evidence"]], evidence_ids)
                self.assertEqual(
                    {item["field"]: item["observed"] for item in case["policy_check"]["comparisons"]}, observed,
                )
                current_export = (self.directory / "events.jsonl").read_bytes()
                if original_export is None:
                    original_export = current_export
                self.assertEqual(current_export, original_export)
        standalone = subprocess.run(
            [sys.executable, "-m", "sentinelai", "triage", "--file", str(self.directory / "events.jsonl"),
             "--alert", "r001", "--json"], cwd=REPO, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        report = json.loads(standalone.stdout)
        self.assertEqual(report["next_check"], TRIAGE_CHECK_TEXT["review_inline_result"])
        self.assertEqual(report["snort_result"], "unknown")
        self.assertEqual(report["connection"]["outcome"], "allowed")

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
