import asyncio
import json
import subprocess
import sys
import unittest
from pathlib import Path

import httpx

from sentinelai.api import MAX_REQUEST_BYTES, app


REPO = Path(__file__).resolve().parents[1]
CHECKLIST = REPO / "examples" / "policy-checklist.json"
EXPORT = REPO / "examples" / "policy-run.jsonl"
ENDPOINT = "/v1/checklist-runs"
START = "2026-12-03T10:00:00Z"
END = "2026-12-03T10:05:00Z"
SUBMITTED_VALUE = "private-synthetic-value"
JSON_HEADERS = {"Content-Type": "application/json"}


def example_payload():
    return {
        "checklist": json.loads(CHECKLIST.read_bytes()),
        "window": {"start": START, "end": END},
        "export": EXPORT.read_bytes().decode("utf-8"),
    }


class ChecklistApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def assert_rejected(self, response, status):
        self.assertEqual(response.status_code, status, response.text)
        self.assertNotIn(SUBMITTED_VALUE, response.text)

    async def test_realistic_mismatched_report_matches_cli_and_returns_200(self):
        result = await asyncio.to_thread(
            subprocess.run,
            [
                sys.executable, "-m", "sentinelai", "checklist",
                "--checklist", str(CHECKLIST), "--file", str(EXPORT),
                "--start", START, "--end", END, "--json",
            ],
            cwd=REPO, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 1, result.stderr)

        response = await self.client.post(ENDPOINT, json=example_payload())

        self.assertEqual(response.status_code, 200, response.text)
        report = response.json()
        self.assertEqual(report, json.loads(result.stdout))
        self.assertIn("mismatch", [case["status"] for case in report["cases"]])

    async def test_rejects_other_content_types_and_malformed_or_duplicate_json(self):
        valid = json.dumps(example_payload())
        malformed = '{"export":"' + SUBMITTED_VALUE
        duplicate = '{"export":"' + SUBMITTED_VALUE + '",' + valid[1:]
        for label, media_type, content, status in (
            ("wrong content type", "text/plain", valid, 415),
            ("malformed", "application/json", malformed, 400),
            ("duplicate export key", "application/json", duplicate, 400),
        ):
            with self.subTest(label=label):
                response = await self.client.post(
                    ENDPOINT, content=content, headers={"Content-Type": media_type},
                )

                self.assert_rejected(response, status)

    async def test_rejects_invalid_checklist_window_or_log_without_echoing_values(self):
        for field in ("checklist", "window", "export"):
            with self.subTest(field=field):
                payload = example_payload()
                if field == "checklist":
                    payload["checklist"]["cases"][0]["expected_snort"] = SUBMITTED_VALUE
                elif field == "window":
                    payload["window"]["start"] = SUBMITTED_VALUE
                else:
                    event = json.loads(payload["export"].splitlines()[0])
                    payload["export"] = json.dumps({**event, "event_type": SUBMITTED_VALUE})

                response = await self.client.post(ENDPOINT, json=payload)

                self.assert_rejected(response, 422)

    async def test_rejects_oversized_stream_without_draining_it(self):
        async def chunks():
            yield SUBMITTED_VALUE.encode()
            yield b"x" * MAX_REQUEST_BYTES
            self.fail("The API kept reading after the request exceeded the size limit")

        request = self.client.build_request("POST", ENDPOINT, content=chunks(), headers=JSON_HEADERS)
        self.assertNotIn("content-length", request.headers)

        response = await self.client.send(request)

        self.assert_rejected(response, 413)

    async def test_rejects_oversized_embedded_export_below_request_limit(self):
        payload = example_payload()
        payload["export"] = SUBMITTED_VALUE.ljust(1_048_577, "x")
        body = json.dumps(payload).encode()
        self.assertLessEqual(len(body), MAX_REQUEST_BYTES)

        response = await self.client.post(ENDPOINT, content=body, headers=JSON_HEADERS)

        self.assert_rejected(response, 413)

    async def test_overlapping_uploads_keep_checklist_ids_and_evidence_separate(self):
        first = example_payload()
        first["checklist"]["id"] = "run-a"
        first["checklist"]["cases"] = first["checklist"]["cases"][:1]
        second = example_payload()
        second["checklist"]["id"] = "run-b"
        second["checklist"]["cases"] = second["checklist"]["cases"][:1]
        rows = [json.loads(line) for line in second["export"].splitlines()]
        rows[0]["inline_result"] = "Block"
        rows[1]["action"] = "Block"
        second["export"] = "\n" + "".join(json.dumps(row) + "\n" for row in rows)

        barrier = asyncio.Barrier(2)

        async def upload(payload):
            body = json.dumps(payload).encode()

            async def chunks():
                yield body[:1]
                await barrier.wait()
                yield body[1:]

            return await self.client.post(ENDPOINT, content=chunks(), headers=JSON_HEADERS)

        responses = await asyncio.wait_for(asyncio.gather(upload(first), upload(second)), timeout=5)

        for response, run_id, status, location in zip(
            responses, ("run-a", "run-b"), ("mismatch", "pass"), ("line 1", "line 2"), strict=True,
        ):
            with self.subTest(run_id=run_id):
                self.assertEqual(response.status_code, 200, response.text)
                report = response.json()
                self.assertEqual(report["checklist_id"], run_id)
                self.assertEqual(report["cases"][0]["status"], status)
                self.assertIn({"id": "r001", "location": location}, report["cases"][0]["evidence"])
