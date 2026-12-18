import json
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sentinelai.__main__ import main
from sentinelai.bedrock_model import TokenUsage
from sentinelai.checkpoint_store import claim_checkpoint, new_checkpoint
from sentinelai.records import InputError


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
EXPORT = EXAMPLES / "policy-run.jsonl"
INSPECTION_PASSAGE = "fmc-77-inspection-mode"


def scripted_model(response=None, *, name="checkpoint-test-model"):
    return SimpleNamespace(model_name=name, chat=Mock(return_value=response))


def tool_request(name, arguments):
    return {"tool_calls": [{"function": {"name": name, "arguments": arguments}}]}


def handoff(check, evidence_ids, guidance_ids=()):
    return {"content": json.dumps({"check": check, "evidence_ids": evidence_ids, "guidance_ids": guidance_ids})}


class InvestigationCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.checkpoint = self.scratch / "investigation.sqlite3"
        self.local_export = self.scratch / "local-review.jsonl"
        events = [json.loads(line) for line in EXPORT.read_text(encoding="utf-8").splitlines()]
        events[1]["action"] = "Unsupported action"
        self.local_export.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")

    def run_cli(self, model, checkpoint_flag, *, export=EXPORT, release="7.7"):
        command = [
            "sentinelai", "investigate", "--checklist", str(EXAMPLES / "policy-checklist.json"),
            "--file", str(export), "--start", "2026-12-03T10:00:00Z", "--end", "2026-12-03T10:05:00Z",
            "--case-id", "branch-a-prevention", "--release", release, "--json",
            checkpoint_flag, str(self.checkpoint),
        ]
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch("sentinelai.bedrock_model.BedrockModel", return_value=model),
            patch.object(sys, "argv", command),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            try:
                exit_code = main()
            except SystemExit as error:
                exit_code = error.code
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def successful_cli(self, model, checkpoint_flag, **overrides):
        exit_code, stdout, stderr = self.run_cli(model, checkpoint_flag, **overrides)
        self.assertEqual(exit_code, 0, stderr)
        return json.loads(stdout)

    def rejected_resume(self, model, **overrides):
        exit_code, stdout, stderr = self.run_cli(model, "--resume-from", **overrides)
        self.assertNotEqual(exit_code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("checkpoint", stderr.lower())
        model.chat.assert_not_called()

    def test_resumes_guidance_at_handoff_and_keeps_trace(self):
        initial_model = scripted_model({
            **tool_request("search_guidance", {"query": "Snort Would Block Detection inspection mode"}),
            "usage": TokenUsage(input_tokens=80, output_tokens=8),
        })

        paused = self.successful_cli(initial_model, "--pause-after-lookup")

        self.assertEqual(paused["mode"], "paused")
        self.assertEqual([step["name"] for step in paused["steps"]], ["select_tool", "search_guidance"])
        initial_model.chat.assert_called_once()
        self.assertIsNotNone(initial_model.chat.call_args.kwargs.get("tools"))
        self.assertIsNone(initial_model.chat.call_args.kwargs.get("output_schema"))
        with self.checkpoint.open("rb") as file:
            self.assertEqual(file.read(16), b"SQLite format 3\x00")

        resumed_model = scripted_model(handoff("verify_inspection_mode", ["r001"], [INSPECTION_PASSAGE]))
        with patch("sentinelai.investigation.search_guidance", side_effect=AssertionError("Lookup repeated")):
            completed = self.successful_cli(resumed_model, "--resume-from")

        resumed_model.chat.assert_called_once()
        messages = resumed_model.chat.call_args.args[0]
        kwargs = resumed_model.chat.call_args.kwargs
        self.assertIsNone(kwargs.get("tools"))
        self.assertEqual(kwargs["output_schema"]["properties"]["evidence_ids"]["items"]["enum"], ["r001", "r002"])
        context = json.loads(messages[-1]["content"])
        self.assertIn(INSPECTION_PASSAGE, [passage["id"] for passage in context["tool_result"]["guidance"]])
        self.assertEqual(completed["mode"], "assisted")
        self.assertEqual(completed["case"]["status"], "mismatch")
        self.assertEqual(completed["evidence_ids"], ["r001"])
        self.assertEqual([passage["id"] for passage in completed["guidance"]], [INSPECTION_PASSAGE])
        self.assertEqual(completed["trace_id"], paused["trace_id"])
        self.assertEqual(completed["steps"][:-1], paused["steps"])
        self.assertEqual(completed["steps"][0]["usage"], {"input_tokens": 80, "output_tokens": 8})
        self.assertEqual(completed["steps"][-1]["name"], "draft_handoff")

    def test_changed_inputs_do_not_consume_checkpoint_and_completed_resume_cannot_replay(self):
        initial_model = scripted_model(tool_request("read_evidence", {"record_id": "r002"}))
        paused = self.successful_cli(initial_model, "--pause-after-lookup", export=self.local_export)
        changed_export = self.scratch / "changed.jsonl"
        changed_export.write_text(
            self.local_export.read_text(encoding="utf-8").replace("2026-12-03T10:02:02Z", "2026-12-03T10:02:03Z", 1),
            encoding="utf-8",
        )

        with self.subTest(change="release"):
            self.rejected_resume(scripted_model(), release="7.1", export=self.local_export)
        with self.subTest(change="export"):
            self.rejected_resume(scripted_model(), export=changed_export)
        with self.subTest(change="model"):
            self.rejected_resume(scripted_model(name="another-model"), export=self.local_export)

        resumed_model = scripted_model(handoff("review_connection_end_action", ["r002"]))
        completed = self.successful_cli(resumed_model, "--resume-from", export=self.local_export)

        self.assertEqual(completed["mode"], "assisted")
        self.assertEqual(completed["trace_id"], paused["trace_id"])
        resumed_model.chat.assert_called_once()
        context = json.loads(resumed_model.chat.call_args.args[0][-1]["content"])
        evidence = context["tool_result"]
        self.assertEqual(set(evidence), {"record_id", "event_type", "comparisons"})
        self.assertEqual((evidence["record_id"], evidence["event_type"]), ("r002", "connection_end"))
        self.assertEqual(evidence["comparisons"][0]["observed"], "unknown")
        self.assertEqual(context["default_check"], "review_connection_end_action")
        self.assertFalse(context["verified_case"]["requires_guidance"])

        self.rejected_resume(scripted_model(), export=self.local_export)

    def test_failed_lookup_leaves_no_checkpoint(self):
        model = scripted_model(tool_request("search_guidance", {"query": "glockenspiel octopus"}))

        result = self.successful_cli(model, "--pause-after-lookup")

        self.assertEqual((result["mode"], result["reason"]), ("rules_fallback", "no_guidance"))
        model.chat.assert_called_once()
        self.assertFalse(self.checkpoint.exists())

    def test_tampered_checkpoint_cannot_restore_another_cases_evidence(self):
        initial_model = scripted_model(tool_request("read_evidence", {"record_id": "r002"}))
        self.successful_cli(initial_model, "--pause-after-lookup", export=self.local_export)
        with closing(sqlite3.connect(self.checkpoint)) as connection, connection:
            payload = json.loads(connection.execute("SELECT payload FROM checkpoint WHERE id = 1").fetchone()[0])
            payload["lookup_ids"] = ["r003"]
            connection.execute("UPDATE checkpoint SET payload = ? WHERE id = 1", (json.dumps(payload),))

        blocked_model = scripted_model()
        exit_code, stdout, stderr = self.run_cli(blocked_model, "--resume-from", export=self.local_export)

        self.assertNotEqual(exit_code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("selected case", stderr)
        self.assertNotIn("r003", stderr)
        blocked_model.chat.assert_not_called()

    def test_policy_mismatch_read_cannot_create_a_checkpoint(self):
        model = scripted_model(tool_request("read_evidence", {"record_id": "r002"}))

        result = self.successful_cli(model, "--pause-after-lookup")

        self.assertEqual((result["mode"], result["reason"]), ("rules_fallback", "guidance_required"))
        model.chat.assert_called_once()
        self.assertFalse(self.checkpoint.exists())

    def test_tampered_lookup_cannot_resume_a_policy_mismatch_without_guidance(self):
        initial_model = scripted_model(tool_request(
            "search_guidance", {"query": "Snort Would Block Detection inspection mode"},
        ))
        self.successful_cli(initial_model, "--pause-after-lookup")
        with closing(sqlite3.connect(self.checkpoint)) as connection, connection:
            payload = json.loads(connection.execute("SELECT payload FROM checkpoint WHERE id = 1").fetchone()[0])
            payload["tool"] = "read_evidence"
            payload["lookup_ids"] = ["r002"]
            payload["steps"][1]["name"] = "read_evidence"
            connection.execute("UPDATE checkpoint SET payload = ? WHERE id = 1", (json.dumps(payload),))
        resumed_model = scripted_model()

        result = self.successful_cli(resumed_model, "--resume-from")

        self.assertEqual((result["mode"], result["reason"]), ("rules_fallback", "guidance_required"))
        self.assertEqual([item["name"] for item in result["steps"]], ["select_tool", "read_evidence"])
        self.assertEqual(result["evidence_ids"], [])
        self.assertEqual(result["guidance"], [])
        resumed_model.chat.assert_not_called()
        self.rejected_resume(scripted_model())

    def test_only_one_concurrent_resume_can_claim_a_checkpoint(self):
        payload = "{}"
        with new_checkpoint(self.checkpoint) as save:
            save(payload)

        barrier = Barrier(2, timeout=5)

        def try_claim():
            barrier.wait()
            try:
                claim_checkpoint(self.checkpoint, payload)
            except InputError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(try_claim) for _ in range(2)]
            self.assertEqual(sorted(attempt.result(timeout=10) for attempt in attempts), [False, True])
