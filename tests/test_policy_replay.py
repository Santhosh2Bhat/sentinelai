import json
import unittest
from copy import deepcopy
from unittest.mock import patch

import httpx
from pydantic import ValidationError

from sentinelai.api import app
from sentinelai.policy_replay import ReplaySet, load_replays, public_replay_html


def fixture():
    result = {
        "schema_version": "1", "mode": "adaptive", "outcome": "insufficient_evidence",
        "next_check": "Obtain the event-time policy.", "event_ids": ["r001"], "artifact_ids": [],
        "guidance_ids": [], "observations": [{
            "id": "o001", "name": "preloaded_event", "status": "ok", "refs": ["r001"],
            "data": {"record_id": "r001", "event_type": "intrusion", "timestamp": "2026-12-18T01:00:00Z", "inline_result": "would_block"},
        }], "steps": [], "usage": {"model_calls": 1, "calls_with_usage": 0, "input_tokens": 0, "output_tokens": 0},
        "model": "reference-controller-no-llm", "run_id": "00000000-0000-4000-8000-000000000001", "reason": "verified_handoff",
    }
    return {
        "schema_version": "1", "provenance": "synthetic", "recording_kind": "scripted",
        "recorded_at_utc": "2026-12-18T01:01:00Z", "source_commit": "a" * 40,
        "cases": [{"id": "sample", "title": "Missing policy", "question": "What evidence is missing?", "result": result}],
    }


class PolicyReplayValidationTests(unittest.TestCase):
    def test_only_validated_model_steps_can_record_read_batch_counts(self):
        valid = fixture()
        valid["cases"][0]["result"]["steps"] = [{
            "name": "model_call", "status": "ok", "elapsed_ms": 1, "proposed_read_count": 2,
        }]
        ReplaySet.model_validate(valid)
        for name, status, count in (("finish", "ok", 2), ("model_call", "failed", 2),
                                    ("model_call", "ok", 5), ("model_call", "ok", True)):
            invalid = deepcopy(valid)
            invalid["cases"][0]["result"]["steps"][0].update(name=name, status=status, proposed_read_count=count)
            with self.subTest(name=name, status=status, count=count), self.assertRaises(ValidationError):
                ReplaySet.model_validate(invalid)

    def test_safe_recording_is_valid_and_cloud_fields_are_bounded(self):
        document = ReplaySet.model_validate(fixture())
        self.assertEqual(document.provenance, "synthetic")
        self.assertEqual(document.cases[0].result["outcome"], "insufficient_evidence")
        for usage in (
            {"model_calls": 6, "calls_with_usage": 1, "input_tokens": 1, "output_tokens": 1},
            {"model_calls": 1, "calls_with_usage": 2, "input_tokens": 1, "output_tokens": 1},
            {"model_calls": 1, "calls_with_usage": 1, "input_tokens": -1, "output_tokens": 1},
        ):
            invalid = fixture()
            invalid["cases"][0]["result"]["usage"] = usage
            with self.assertRaises(ValidationError):
                ReplaySet.model_validate(invalid)

    def test_private_record_fields_and_unapproved_links_are_rejected(self):
        for key in ("device_uuid", "source_ip", "source_label", "signature"):
            invalid = fixture()
            invalid["cases"][0]["result"]["observations"][0]["data"][key] = "private-canary"
            with self.subTest(key=key), self.assertRaises(ValidationError):
                ReplaySet.model_validate(invalid)
        for url in ("javascript:alert(1)", "https://example.com/guide", "https://www.cisco.com.evil.test/"):
            invalid = fixture()
            invalid["cases"][0]["result"]["observations"].append({
                "id": "o002", "name": "search_guidance", "status": "ok", "refs": ["fmc-77-inspection-mode"],
                "data": {"release": "7.7", "guidance": [{"source_url": url}]},
            })
            with self.subTest(url=url), self.assertRaises(ValidationError):
                ReplaySet.model_validate(invalid)

    def test_static_replay_has_only_local_assets_and_no_inline_execution(self):
        html = public_replay_html("default-src 'self'; script-src 'self'; form-action 'none'")
        self.assertIn('src="./assets/investigation.js"', html)
        self.assertIn('href="./assets/investigation.css"', html)
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<style>", html)

    def test_nested_source_and_request_fields_cannot_smuggle_private_metadata(self):
        invalid = fixture()
        invalid["cases"][0]["result"]["observations"].append({
            "id": "o002", "name": "read_deployment_history", "status": "ok", "refs": ["d001"],
            "data": {"id": "d001", "entries": [{
                "effective_from": "2026-12-18T00:00:00Z", "revision": "r1", "operator_note": "private-canary",
            }]},
        })
        with self.assertRaises(ValidationError):
            ReplaySet.model_validate(invalid)
        for request in (
            {"name": "read_policy_snapshot", "arguments": {"artifact_id": "p001", "customer_secret": "private-canary"}},
            {"name": "finish", "arguments": {"outcome": "insufficient_evidence", "event_ids": ["r001"],
                                           "artifact_ids": [], "guidance_ids": [], "operator_note": "private-canary"}},
        ):
            invalid = fixture()
            invalid["cases"][0]["result"]["steps"] = [{
                "name": request["name"], "status": "ok", "elapsed_ms": 1, "request": request,
            }]
            with self.subTest(request=request), self.assertRaises(ValidationError):
                ReplaySet.model_validate(invalid)


class PolicyReplayApiTests(unittest.IsolatedAsyncioTestCase):
    async def test_page_assets_and_recording_are_available_without_model_dependencies(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            for path in ("/investigation.html", "/assets/investigation.css", "/assets/investigation.js", "/adaptive-replays.json"):
                response = await client.get(path)
                self.assertEqual(response.status_code, 200, path)
            response = await client.get("/adaptive-replays.json")
            self.assertEqual(response.json(), load_replays().model_dump(mode="json"))
            self.assertEqual(response.headers["cache-control"], "no-store")
