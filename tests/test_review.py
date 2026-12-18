import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx

from sentinelai.api import MAX_REQUEST_BYTES, app
from sentinelai.review import record_review


PROJECT = Path(__file__).resolve().parents[1]
CASE_ID = "branch-a-prevention"
REVIEWER = "demo-reviewer"
REVIEW_ENDPOINT = "/v1/reviews"
SAMPLE_ARGS = [
    "--checklist", str(PROJECT / "examples/policy-checklist.json"), "--file", str(PROJECT / "examples/policy-run.jsonl"),
    "--start", "2026-12-03T10:00:00Z", "--end", "2026-12-03T10:05:00Z", "--json",
]


class ReviewCliTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.report = self.scratch / "checklist.json"
        self.output = self.scratch / "review.json"
        run = subprocess.run(
            [sys.executable, "-B", "-m", "sentinelai", "checklist", *SAMPLE_ARGS],
            cwd=PROJECT, capture_output=True, timeout=10,
        )
        self.assertEqual(run.returncode, 1, run.stderr.decode())
        self.report_bytes = run.stdout
        self.report.write_bytes(self.report_bytes)
        self.case = next(case for case in json.loads(self.report_bytes)["cases"] if case["case_id"] == CASE_ID)

    def review(self, decision, *extras, case_id=CASE_ID, report=None, output=None):
        script = """
import sys
for name in ("sentinelai.bedrock_model", "boto3", "langgraph"):
    sys.modules[name] = None
from sentinelai.__main__ import main
raise SystemExit(main())
"""
        return subprocess.run(
            [sys.executable, "-B", "-c", script, "review", "--report", str(report or self.report),
             "--case-id", case_id, "--reviewer", REVIEWER, "--decision", decision,
             "--output", str(output or self.output), *extras],
            cwd=PROJECT, capture_output=True, text=True, timeout=10,
        )

    def save_assisted_report(self):
        from sentinelai.__main__ import main

        model = SimpleNamespace(
            model_name="review-test-model",
            chat=Mock(side_effect=[
                {"tool_calls": [{"function": {
                    "name": "search_guidance",
                    "arguments": {"query": "Snort Would Block Detection inspection mode"},
                }}]},
                {"content": json.dumps({
                    "check": "verify_inspection_mode",
                    "evidence_ids": ["r001"],
                    "guidance_ids": ["fmc-77-inspection-mode"],
                })},
            ]),
        )
        command = ["sentinelai", "investigate", *SAMPLE_ARGS, "--case-id", CASE_ID, "--release", "7.7"]
        stdout = StringIO()
        with (
            patch("sentinelai.bedrock_model.BedrockModel", return_value=model),
            patch.object(sys, "argv", command),
            redirect_stdout(stdout),
        ):
            self.assertEqual(main(), 0)
        self.assertEqual(model.chat.call_count, 2)
        draft = json.loads(stdout.getvalue())
        self.assertEqual(draft["mode"], "assisted")
        path = self.scratch / "investigation.json"
        path.write_text(stdout.getvalue(), encoding="utf-8")
        return path, draft

    def test_checklist_decisions_keep_findings_and_record_provenance(self):
        replacement = "Review the effective rule deployment in FMC."
        for decision, reviewed_next_check, extras in (
            ("approve", self.case["next_check"], ()),
            ("edit", replacement, ("--next-check", replacement)),
            ("reject", None, ()),
        ):
            with self.subTest(decision=decision):
                output = self.scratch / f"{decision}.json"
                result = self.review(decision, "--note", "Reviewed the cited records.", *extras, output=output)

                self.assertEqual(result.returncode, 0, result.stderr)
                review = json.loads(output.read_bytes())
                self.assertEqual(review["case"], self.case)
                self.assertEqual((review["reviewer"], review["decision"]), (REVIEWER, decision))
                self.assertEqual(review["source_kind"], "checklist")
                self.assertEqual(review["source_report_sha256"], sha256(self.report_bytes).hexdigest())
                self.assertIsNone(review.get("trace_id"))
                self.assertEqual(review["note"], "Reviewed the cited records.")
                self.assertEqual(review["reviewed_next_check"], reviewed_next_check)
                self.assertEqual(review["draft"]["mode"], "rules")
                self.assertEqual(review["draft"]["next_check"], self.case["next_check"])
                self.assertEqual(review["draft"]["evidence_ids"], ["r001", "r002"])
                self.assertEqual(review["draft"]["guidance"], [])
                self.assertEqual(self.report.read_bytes(), self.report_bytes)

    def test_investigation_review_keeps_trace_and_the_agents_citations(self):
        report, draft = self.save_assisted_report()

        result = self.review("approve", report=report)

        self.assertEqual(result.returncode, 0, result.stderr)
        review = json.loads(self.output.read_bytes())
        self.assertEqual(review["case"], draft["case"])
        self.assertEqual(review["trace_id"], draft["trace_id"])
        self.assertEqual(review["source_kind"], "investigation")
        self.assertEqual(review["source_report_sha256"], sha256(report.read_bytes()).hexdigest())
        self.assertEqual(review["reviewed_next_check"], draft["next_check"])
        reference_fields = ("id", "release", "title", "source_url", "source_section")
        self.assertEqual(review["draft"], {
            "mode": "assisted", "next_check": draft["next_check"], "evidence_ids": ["r001"],
            "guidance": [{field: passage[field] for field in reference_fields} for passage in draft["guidance"]],
        })

    def test_invalid_review_does_not_create_or_overwrite_output(self):
        requests = [
            ("unknown case", ("approve",), {"case_id": "missing-case"}),
            ("edit missing replacement", ("edit",), {}),
            ("replacement on approve", ("approve", "--next-check", "Unexpected replacement"), {}),
            ("existing output", ("reject",), {"output": self.report}),
        ]
        for label, args, kwargs in requests:
            with self.subTest(label=label):
                result = self.review(*args, **kwargs)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.report.read_bytes(), self.report_bytes)

    def test_paused_or_cross_case_evidence_report_cannot_be_reviewed(self):
        report, draft = self.save_assisted_report()
        for label, changed in (
            ("paused", {**draft, "mode": "paused"}),
            ("other case", {**draft, "evidence_ids": ["r003"]}),
        ):
            with self.subTest(label=label):
                report.write_text(json.dumps(changed), encoding="utf-8")
                result = self.review("approve", report=report)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.output.exists())


class ReviewApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        examples = PROJECT / "examples"
        run = await self.client.post("/v1/checklist-runs", json={
            "checklist": json.loads((examples / "policy-checklist.json").read_bytes()),
            "export": (examples / "policy-run.jsonl").read_text(encoding="utf-8"),
            "window": {"start": "2026-12-03T10:00:00Z", "end": "2026-12-03T10:05:00Z"},
        })
        self.assertEqual(run.status_code, 200, run.text)
        self.case = next(case for case in run.json()["cases"] if case["case_id"] == CASE_ID)
        self.report = "\ufeff\n" + run.text + "\n "
        self.request = {"report": self.report, "case_id": CASE_ID, "reviewer": REVIEWER, "decision": "approve"}

    async def test_download_matches_file_review_and_preserves_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            source.write_bytes(self.report.encode("utf-8"))
            note = " Reviewed the cited records. "
            replacement = "Review the effective rule deployment in FMC."
            for decision, next_check, expected in (
                ("approve", None, self.case["next_check"]),
                ("edit", replacement, replacement),
                ("reject", None, None),
            ):
                with self.subTest(decision=decision):
                    output = Path(directory) / f"{decision}.json"
                    fields = {"decision": decision, "note": note, "next_check": next_check}
                    with (
                        patch("sentinelai.review._read_report", side_effect=AssertionError("Unexpected file read")),
                        patch("sentinelai.review._write_exclusive", side_effect=AssertionError("Unexpected file write")),
                        patch.dict(sys.modules, {"sentinelai.bedrock_model": None, "boto3": None, "langgraph": None}),
                    ):
                        response = await self.client.post(REVIEW_ENDPOINT, json={**self.request, **fields})

                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertEqual(response.headers["cache-control"], "no-store")
                    self.assertEqual(response.headers["content-disposition"],
                                     'attachment; filename="sentinelai-review.json"')
                    received = response.json()
                    self.assertEqual(received["case"], self.case)
                    self.assertEqual(received["source_report_sha256"], sha256(source.read_bytes()).hexdigest())
                    self.assertEqual(received["reviewed_next_check"], expected)
                    self.assertEqual(received["draft"]["next_check"], self.case["next_check"])
                    self.assertEqual(received["draft"]["evidence_ids"], ["r001", "r002"])

                    record_review(source, output, case_id=CASE_ID, reviewer=REVIEWER, **fields)
                    file_record = json.loads(output.read_bytes())
                    self.assertEqual(
                        {key: value for key, value in received.items() if key != "reviewed_at"},
                        {key: value for key, value in file_record.items() if key != "reviewed_at"},
                    )

    async def test_rejects_invalid_review_fields_without_echoing_submitted_values(self):
        marker = "private-review-test-value"
        invalid_utf8 = marker + "\ud800"
        forbidden = (
            ("wrong case", {"case_id": marker}),
            ("unexpected field", {marker: marker}),
            ("missing replacement", {"decision": "edit"}),
            ("blank replacement", {"decision": "edit", "next_check": " \t "}),
            ("replacement on approval", {"next_check": marker}),
            ("blank note", {"note": " \n "}),
            ("invalid decision", {"decision": marker}),
            ("invalid report Unicode", {"report": invalid_utf8}),
            ("invalid reviewer Unicode", {"reviewer": invalid_utf8}),
            ("invalid note Unicode", {"note": invalid_utf8}),
            ("invalid replacement Unicode", {"decision": "edit", "next_check": invalid_utf8}),
        )
        for label, fields in forbidden:
            with self.subTest(label=label):
                response = await self.client.post(
                    REVIEW_ENDPOINT, content=json.dumps({**self.request, **fields}),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(response.status_code, 422, response.text)
                self.assertNotIn(marker, response.text)
                self.assertNotIn("content-disposition", response.headers)

    async def test_rejects_malformed_wrapped_and_oversized_reports(self):
        marker = "private-review-test-value"
        wrapped = json.dumps({"report": json.loads(self.report.encode("utf-8")), "source_records": {"r001": marker}})
        for label, report, status in (
            ("malformed report", '{"cases":' + marker, 422),
            ("wrapped report", wrapped, 422),
            ("oversized report", marker.ljust(MAX_REQUEST_BYTES + 1, "x"), 413),
        ):
            with self.subTest(label=label):
                response = await self.client.post(REVIEW_ENDPOINT, json={**self.request, "report": report})
                self.assertEqual(response.status_code, status, response.text)
                self.assertNotIn(marker, response.text)
                self.assertNotIn("content-disposition", response.headers)

        malformed = await self.client.post(
            REVIEW_ENDPOINT, content='{"report":"' + marker, headers={"Content-Type": "application/json"},
        )
        self.assertEqual(malformed.status_code, 400, malformed.text)
        self.assertNotIn(marker, malformed.text)
