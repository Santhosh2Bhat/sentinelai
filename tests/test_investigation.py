import json
import sys
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from sentinelai.__main__ import main
from sentinelai.bedrock_model import ModelError, TokenUsage
from sentinelai.checklist import RunWindow, load_checklist, run_checklist
from sentinelai.guidance import load_corpus
from sentinelai.investigation import run_investigation
from sentinelai.records import load_log


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
RELEASE = "7.7"
INSPECTION_PASSAGE = "fmc-77-inspection-mode"
INSPECTION_QUERY = "Snort Would Block Detection inspection mode"


class FakeModel:
    model_name = "fake-model"

    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def chat(self, messages, *, tools=None, output_schema=None):
        self.calls.append((deepcopy(messages), deepcopy(tools), deepcopy(output_schema)))
        try:
            response = next(self.responses)
        except StopIteration as error:
            raise AssertionError("Unexpected model call") from error
        if isinstance(response, ModelError):
            raise response
        return response


def tool_call(name, arguments):
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": arguments}}],
    }


def handoff(*, evidence_ids=("r001",), guidance_ids=(INSPECTION_PASSAGE,)):
    return {
        "role": "assistant",
        "content": json.dumps({
            "check": "verify_inspection_mode",
            "evidence_ids": evidence_ids,
            "guidance_ids": guidance_ids,
        }),
    }


class InvestigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = load_log(EXAMPLES / "policy-run.jsonl")
        cls.corpus = load_corpus()
        checklist = load_checklist(EXAMPLES / "policy-checklist.json")
        window = RunWindow(start="2026-12-03T10:00:00Z", end="2026-12-03T10:05:00Z")
        run = run_checklist(checklist, cls.records, window)
        cls.cases = {case.case_id: case for case in run.cases}

    def investigate(self, model):
        case = self.cases["branch-a-prevention"]
        expected_case = case.model_dump(mode="json")

        result = run_investigation(case, self.records, self.corpus, RELEASE, model)

        self.assertEqual(result.case.model_dump(mode="json"), expected_case)
        self.assertEqual(case.model_dump(mode="json"), expected_case)
        return result

    def test_accepts_supported_citations_and_keeps_the_rules_verdict(self):
        model = FakeModel(tool_call("search_guidance", {"query": INSPECTION_QUERY}), handoff())

        result = self.investigate(model)

        self.assertEqual(result.mode, "assisted")
        self.assertEqual(result.case.status, "mismatch")
        self.assertTrue(result.next_check)
        self.assertEqual(result.evidence_ids, ("r001",))
        self.assertEqual(tuple(passage.id for passage in result.guidance), (INSPECTION_PASSAGE,))
        self.assertEqual(result.guidance[0].release, RELEASE)
        self.assertEqual([(step.name, step.status) for step in result.steps], [
            ("select_tool", "ok"), ("search_guidance", "ok"), ("draft_handoff", "ok"),
        ])
        self.assertEqual(len(model.calls), 2)
        self.assertIsNotNone(model.calls[0][1])
        self.assertIsNotNone(model.calls[1][2])
        other_device = self.records[2].record.device_uuid
        for messages, _, _ in model.calls:
            payload = json.dumps(messages)
            self.assertNotIn(other_device, payload)
            self.assertNotIn(result.case.case_id, payload)

    def test_rejects_citations_the_run_cannot_support(self):
        invalid_drafts = (
            ("invented evidence", handoff(evidence_ids=("r999",))),
            ("outside case evidence", handoff(evidence_ids=("r003",))),
            ("invented guidance", handoff(guidance_ids=("invented-guidance",))),
            ("unretrieved guidance", handoff(guidance_ids=("fmc-77-connection-end",))),
        )
        for invalid, draft in invalid_drafts:
            with self.subTest(invalid=invalid):
                model = FakeModel(tool_call("search_guidance", {"query": INSPECTION_QUERY}), draft)

                result = self.investigate(model)

                self.assertEqual((result.mode, result.reason), ("rules_fallback", "invalid_handoff"))
                self.assertEqual(result.next_check, self.cases["branch-a-prevention"].next_check)
                self.assertNotIn("r999", result.evidence_ids)
                self.assertNotIn("r003", result.evidence_ids)
                self.assertTrue(all(passage.id == INSPECTION_PASSAGE for passage in result.guidance))
                self.assertEqual((result.steps[-1].name, result.steps[-1].status), ("draft_handoff", "failed"))
                self.assertEqual(len(model.calls), 2)

    def test_cli_trace_keeps_reported_usage_and_omits_case_content(self):
        model = FakeModel(
            {
                **tool_call("search_guidance", {"query": INSPECTION_QUERY + " trace-private-query"}),
                "usage": TokenUsage(input_tokens=80, output_tokens=8),
            },
            {
                **handoff(evidence_ids=("r999",)),
                "usage": TokenUsage(input_tokens=100, output_tokens=10),
            },
        )
        command = [
            "sentinelai", "investigate", "--checklist", str(EXAMPLES / "policy-checklist.json"),
            "--file", str(EXAMPLES / "policy-run.jsonl"),
            "--start", "2026-12-03T10:00:00Z", "--end", "2026-12-03T10:05:00Z",
            "--case-id", "branch-a-prevention", "--release", RELEASE, "--trace-only",
        ]
        output = StringIO()
        with (
            patch("sentinelai.bedrock_model.BedrockModel", return_value=model),
            patch.object(sys, "argv", command),
            redirect_stdout(output),
        ):
            self.assertEqual(main(), 0)

        trace = json.loads(output.getvalue())
        self.assertEqual(set(trace), {"schema_version", "trace_id", "model", "mode", "reason", "usage", "steps"})
        self.assertEqual(trace["schema_version"], "1")
        self.assertEqual(UUID(trace["trace_id"]).version, 4)
        self.assertEqual((trace["mode"], trace["reason"]), ("rules_fallback", "invalid_handoff"))
        self.assertEqual(trace["usage"], {
            "model_calls": 2, "calls_with_usage": 2, "input_tokens": 180, "output_tokens": 18,
        })
        select, lookup, draft = trace["steps"]
        self.assertEqual(select["usage"], {"input_tokens": 80, "output_tokens": 8})
        self.assertNotIn("usage", lookup)
        self.assertEqual((draft["status"], draft["usage"]), ("failed", {"input_tokens": 100, "output_tokens": 10}))
        for private_text in ("branch-a-prevention", "trace-private-query", "r999", "r001", INSPECTION_PASSAGE):
            self.assertNotIn(private_text, output.getvalue())

    def test_rejects_a_tool_read_for_a_different_case(self):
        other_case = next(record for record in self.records if record.id == "r003")
        self.assertNotIn(other_case.id, [record.id for record in self.cases["branch-a-prevention"].evidence])
        model = FakeModel(tool_call("read_evidence", {"record_id": other_case.id}))

        result = self.investigate(model)

        self.assertEqual((result.mode, result.reason), ("rules_fallback", "invalid_tool_call"))
        self.assertNotIn(other_case.id, result.evidence_ids)
        self.assertEqual(len(model.calls), 1)

    def test_reads_normalized_details_from_a_cited_record(self):
        model = FakeModel(
            tool_call("read_evidence", {"record_id": "r002"}),
            {"content": json.dumps({
                "check": "review_cited_records", "evidence_ids": ["r002"], "guidance_ids": [],
            })},
        )

        result = self.investigate(model)

        self.assertEqual(result.mode, "assisted")
        self.assertEqual(result.evidence_ids, ("r002",))
        self.assertEqual(result.guidance, ())
        messages, _, schema = model.calls[1]
        record = json.loads(messages[-1]["content"])["tool_result"]
        self.assertEqual((record["record_id"], record["event_type"]), ("r002", "connection_end"))
        self.assertEqual(record["comparisons"][0]["observed"], "allowed")
        self.assertEqual(set(record), {"record_id", "event_type", "comparisons"})
        self.assertEqual(schema["properties"]["guidance_ids"]["maxItems"], 0)

    def test_falls_back_when_the_model_is_unavailable(self):
        model = FakeModel(ModelError("the model is unavailable"))

        result = self.investigate(model)

        self.assertEqual((result.mode, result.reason), ("rules_fallback", "model_unavailable"))
        self.assertEqual(result.next_check, self.cases["branch-a-prevention"].next_check)
        self.assertEqual((result.steps[-1].name, result.steps[-1].status), ("select_tool", "failed"))
        self.assertIsNone(result.steps[-1].usage)
        self.assertEqual((result.usage.model_calls, result.usage.calls_with_usage), (1, 0))
        self.assertEqual(len(model.calls), 1)

    def test_search_without_relevant_guidance_keeps_the_rules_report(self):
        model = FakeModel(tool_call("search_guidance", {"query": "glockenspiel octopus"}))

        result = self.investigate(model)

        self.assertEqual((result.mode, result.reason), ("rules_fallback", "no_guidance"))
        self.assertEqual(result.guidance, ())
        self.assertEqual(result.next_check, self.cases["branch-a-prevention"].next_check)
        self.assertEqual(len(model.calls), 1)

    def test_passing_case_skips_the_model(self):
        case = self.cases["pilot-detection"]
        model = FakeModel()

        result = run_investigation(case, self.records, self.corpus, RELEASE, model)

        self.assertEqual(case.status, "pass")
        self.assertEqual(result.case, case)
        self.assertEqual((result.mode, result.reason), ("rules_fallback", "not_required"))
        self.assertEqual(result.next_check, case.next_check)
        self.assertEqual(model.calls, [])
        self.assertEqual(result.usage.model_calls, 0)
