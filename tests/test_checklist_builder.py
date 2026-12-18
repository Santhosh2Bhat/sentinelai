import json
import unittest

import httpx

from sentinelai.api import app


MAX_SID = (1 << 64) - 1
SELECTORS_PATH = "/v1/checklist-selectors"
BUILD_PATH = "/v1/checklists"
TIMESTAMP = "2026-12-03T10:01:00Z"


def intrusion(device, sid, **fields):
    return {"event_type": "intrusion", "timestamp": TIMESTAMP, "device_uuid": device, "sid": sid, **fields}


class ChecklistBuilderTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def assert_no_store(self, response):
        directives = response.headers.get("cache-control", "").lower().split(",")
        self.assertIn("no-store", {directive.strip() for directive in directives})

    async def test_selectors_deduplicate_complete_intrusion_pairs_without_rounding(self):
        rows = [
            intrusion("Device-A", MAX_SID, signature="Example signature"),
            intrusion("DEVICE-A", MAX_SID, signature="Example signature"),
            intrusion("device-a", MAX_SID - 1),
            intrusion("device-b", MAX_SID),
            intrusion(None, MAX_SID),
            intrusion("device-c", None),
            {**intrusion("device-d", MAX_SID), "event_type": "connection_end"},
        ]
        export = "\n".join(json.dumps(row) for row in rows)

        response = await self.client.post(SELECTORS_PATH, json={"export": export})

        self.assertEqual(response.status_code, 200, response.text)
        self.assert_no_store(response)
        data = response.json()
        self.assertCountEqual(data["selectors"], [
            {"device_uuid": "device-a", "sid": str(MAX_SID), "signature": "Example signature"},
            {"device_uuid": "device-a", "sid": str(MAX_SID - 1), "signature": None},
            {"device_uuid": "device-b", "sid": str(MAX_SID), "signature": None},
        ])
        self.assertCountEqual(data["expected_snort"], [
            "alert_only", "drop", "block", "reject", "partial_block", "would_drop", "would_block", "would_reject",
        ])
        self.assertCountEqual(data["expected_connection"], ["allowed", "blocked"])

    async def test_downloaded_checklist_round_trips_with_exact_labels_and_uint64_sid(self):
        connection = {
            "first_packet_time": TIMESTAMP, "connection_instance_id": 1, "connection_counter": MAX_SID,
        }
        rows = [
            intrusion("device-a", MAX_SID, inline_result="Would drop", **connection),
            {
                **connection, "event_type": "connection_end", "timestamp": "2026-12-03T10:01:05Z",
                "device_uuid": "device-a", "action": "Allow",
            },
            intrusion("device-b", 101, inline_result="Alert"),
        ]
        cases = [
            {"id": "simulation", "device_uuid": "device-a", "sid": str(MAX_SID),
             "expected_snort": "would_drop", "expected_connection": "allowed"},
            {"id": "alert", "device_uuid": "device-b", "sid": 101, "expected_snort": "alert_only"},
        ]

        downloaded = await self.client.post(BUILD_PATH, json={"id": "lab-rollout", "cases": cases})

        self.assertEqual(downloaded.status_code, 200, downloaded.text)
        self.assert_no_store(downloaded)
        self.assertEqual(downloaded.headers["content-type"].partition(";")[0], "application/json")
        self.assertEqual(downloaded.headers["content-disposition"].partition(";")[0].lower(), "attachment")
        checklist = downloaded.json()
        self.assertEqual(checklist["schema_version"], "1")
        self.assertEqual(checklist["id"], "lab-rollout")
        self.assertEqual(
            [(case["id"], case["sid"], case["expected_snort"]) for case in checklist["cases"]],
            [("simulation", MAX_SID, "would_drop"), ("alert", 101, "alert_only")],
        )
        self.assertEqual(checklist["cases"][0]["expected_connection"], "allowed")
        for case in checklist["cases"]:
            self.assertIs(type(case["sid"]), int)

        verified = await self.client.post("/v1/checklist-runs", json={
            "checklist": downloaded.text,
            "window": {"start": "2026-12-03T10:00:00Z", "end": "2026-12-03T10:05:00Z"},
            "export": json.dumps(rows),
        })

        self.assertEqual(verified.status_code, 200, verified.text)
        checks = verified.json()["cases"]
        self.assertEqual([(case["case_id"], case["status"]) for case in checks],
                         [("simulation", "pass"), ("alert", "pass")])

    async def test_builder_rejects_invalid_and_duplicate_cases(self):
        case = {"id": "test-case", "device_uuid": "device-a", "sid": "101", "expected_snort": "drop"}
        invalid = (
            ("overflowing SID", [{**case, "sid": str(MAX_SID + 1)}]),
            ("negative SID", [{**case, "sid": -1}]),
            ("boolean SID", [{**case, "sid": True}]),
            ("fractional SID", [{**case, "sid": 101.5}]),
            ("nondecimal SID", [{**case, "sid": "1e2"}]),
            ("unsupported expectation", [{**case, "expected_snort": "unknown"}]),
            ("no expectation", [{**case, "expected_snort": None}]),
            ("duplicate ID", [case, {**case, "sid": 102}]),
            ("duplicate selector", [case, {**case, "id": "other-case", "device_uuid": "DEVICE-A", "sid": 101}]),
        )
        for scenario, cases in invalid:
            with self.subTest(scenario=scenario):
                response = await self.client.post(BUILD_PATH, json={"id": "lab-rollout", "cases": cases})

                self.assertEqual(response.status_code, 422, response.text)
