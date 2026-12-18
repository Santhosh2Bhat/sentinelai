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
from sentinelai.checklist import Checklist, ChecklistCase, RunWindow, load_checklist, run_checklist
from sentinelai.guidance import load_corpus
from sentinelai.investigation import run_investigation
from sentinelai.records import load_log, validate_records
from sentinelai.triage import TRIAGE_CHECK_TEXT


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


def handoff(*, check="verify_inspection_mode", evidence_ids=("r001",), guidance_ids=(INSPECTION_PASSAGE,)):
    return {
        "role": "assistant",
        "content": json.dumps({
            "check": check,
            "evidence_ids": evidence_ids,
            "guidance_ids": guidance_ids,
        }),
    }


def evidence_case(*, inline_result="Block", ends=("Block",), start=False, missing_identity=False,
                  repeated_intrusion=False, expected_snort="block", expected_connection="blocked"):
    identity = {
        "device_uuid": "test-device", "first_packet_time": "2026-12-04T09:00:00Z",
        "connection_instance_id": 3, "connection_counter": 410,
    }
    intrusion = {
        **identity, "event_type": "intrusion", "timestamp": "2026-12-04T09:00:01Z",
        "sid": 8123, "inline_result": inline_result,
    }
    if missing_identity:
        del intrusion["connection_instance_id"]
    events = [intrusion]
    if start:
        events.append({
            **identity, "event_type": "connection_start", "timestamp": "2026-12-04T09:00:00Z",
            "action": "Allow",
        })
    for index, action in enumerate(ends, 2):
        event = {**identity, "event_type": "connection_end", "timestamp": f"2026-12-04T09:00:{index:02d}Z"}
        if action is not None:
            event["action"] = action
        events.append(event)
    if repeated_intrusion:
        events.append({**intrusion, "timestamp": "2026-12-04T09:00:30Z", "connection_counter": 411})
    records = validate_records([(f"record {index}", event) for index, event in enumerate(events, 1)])
    checklist = Checklist(schema_version="1", id="evidence-review", cases=(ChecklistCase(
        id="independent-review", device_uuid="test-device", sid=8123,
        expected_snort=expected_snort, expected_connection=expected_connection,
    ),))
    window = RunWindow(start="2026-12-04T09:00:00Z", end="2026-12-04T09:01:00Z")
    return run_checklist(checklist, records, window).cases[0], records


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
        case, records = evidence_case(ends=("Unsupported action",))
        model = FakeModel(
            tool_call("read_evidence", {"record_id": "r002"}),
            {"content": json.dumps({
                "check": "review_connection_end_action", "evidence_ids": ["r002"], "guidance_ids": [],
            })},
        )

        result = run_investigation(case, records, self.corpus, RELEASE, model)

        self.assertEqual(result.mode, "assisted")
        self.assertEqual(result.evidence_ids, ("r002",))
        self.assertEqual(result.guidance, ())
        messages, _, schema = model.calls[1]
        record = json.loads(messages[-1]["content"])["tool_result"]
        self.assertEqual((record["record_id"], record["event_type"]), ("r002", "connection_end"))
        self.assertEqual(record["comparisons"][0]["observed"], "unknown")
        self.assertEqual(set(record), {"record_id", "event_type", "comparisons"})
        self.assertEqual(schema["properties"]["guidance_ids"]["maxItems"], 0)

    def test_policy_mismatch_cannot_use_a_generic_read_to_reach_handoff(self):
        for record_id in ("r001", "r002"):
            with self.subTest(record_id=record_id):
                model = FakeModel({
                    **tool_call("read_evidence", {"record_id": record_id}),
                    "usage": TokenUsage(input_tokens=19, output_tokens=4),
                })

                result = self.investigate(model)

                self.assertEqual((result.mode, result.reason), ("rules_fallback", "guidance_required"))
                self.assertEqual(result.next_check, result.case.next_check)
                self.assertEqual((result.evidence_ids, result.guidance), ((), ()))
                self.assertEqual([(item.name, item.status) for item in result.steps], [
                    ("select_tool", "ok"), ("read_evidence", "failed"),
                ])
                self.assertEqual(len(model.calls), 1)
                self.assertEqual(result.usage.model_dump(), {
                    "model_calls": 1, "calls_with_usage": 1, "input_tokens": 19, "output_tokens": 4,
                })
                facts = json.loads(model.calls[0][0][-1]["content"])
                self.assertTrue(facts["requires_guidance"])
                self.assertEqual(facts["local_check"]["check"], "review_cited_records")

    def test_specific_collection_checks_preserve_findings_without_guidance(self):
        scenarios = (
            ({"ends": (), "start": True}, "look_for_connection_end", "r002", ["r001", "r002"]),
            ({"ends": ()}, "look_for_connection_end", "r001", ["r001"]),
            ({"missing_identity": True}, "get_connection_identity", "r001", ["r001"]),
            ({"ends": ("Unsupported action",)}, "review_connection_end_action", "r002", ["r002"]),
            ({"ends": (None,)}, "review_connection_end_action", "r002", ["r002"]),
            ({"inline_result": "Unrecognized result"}, "review_inline_result", "r001", ["r001"]),
        )
        for options, check, record_id, support in scenarios:
            for fixed_lookup in (False, True):
                with self.subTest(options=options, fixed_lookup=fixed_lookup):
                    case, records = evidence_case(**options)
                    before = case.model_dump(mode="json")
                    draft = handoff(check=check, evidence_ids=(record_id,), guidance_ids=())
                    model = FakeModel(draft) if fixed_lookup else FakeModel(
                        tool_call("read_evidence", {"record_id": record_id}), draft,
                    )

                    result = run_investigation(case, records, self.corpus, RELEASE, model, fixed_lookup=fixed_lookup)

                    self.assertEqual((result.mode, result.reason), ("assisted", "model_assisted"))
                    self.assertEqual(result.case.model_dump(mode="json"), before)
                    self.assertEqual(case.model_dump(mode="json"), before)
                    self.assertEqual(result.case.status, "inconclusive")
                    self.assertEqual(result.next_check_id, check)
                    self.assertEqual(result.next_check, TRIAGE_CHECK_TEXT[check])
                    self.assertEqual(result.evidence_ids, (record_id,))
                    self.assertEqual(result.guidance, ())
                    self.assertEqual([step.name for step in result.steps], (
                        ["read_evidence", "draft_handoff"] if fixed_lookup
                        else ["select_tool", "read_evidence", "draft_handoff"]
                    ))
                    messages, tools, schema = model.calls[-1]
                    self.assertIsNone(tools)
                    self.assertEqual(schema["properties"]["check"], {"type": "string", "enum": [check]})
                    self.assertEqual(schema["properties"]["evidence_ids"]["items"]["enum"], support)
                    self.assertEqual(schema["properties"]["guidance_ids"]["maxItems"], 0)
                    context = json.loads(messages[-1]["content"])
                    self.assertEqual(context["default_check"], check)
                    self.assertEqual(context["verified_case"]["local_check"], {"check": check, "evidence_ids": support})
                    self.assertNotIn(case.case_id, json.dumps(model.calls))

    def test_local_handoff_rejects_wrong_checks_and_unsupported_citations(self):
        case, records = evidence_case(ends=("Unsupported action",))
        drafts = (
            handoff(check="review_inline_result", evidence_ids=("r002",), guidance_ids=()),
            handoff(check="review_cited_records", evidence_ids=("r002",), guidance_ids=()),
            handoff(check="verify_inspection_mode", evidence_ids=("r002",), guidance_ids=()),
            handoff(check="verify_rule_action", evidence_ids=("r002",), guidance_ids=()),
            handoff(check="review_connection_end_action", evidence_ids=("r001",), guidance_ids=()),
            handoff(check="review_connection_end_action", evidence_ids=("r999",), guidance_ids=()),
            handoff(check="review_connection_end_action", evidence_ids=("r002",)),
        )
        for draft in drafts:
            with self.subTest(draft=draft):
                model = FakeModel(tool_call("read_evidence", {"record_id": "r002"}), draft)

                result = run_investigation(case, records, self.corpus, RELEASE, model)

                self.assertEqual((result.mode, result.reason), ("rules_fallback", "invalid_handoff"))
                self.assertEqual(result.next_check, case.next_check)
                self.assertEqual(result.case, case)
                self.assertEqual((result.evidence_ids, result.guidance), ((), ()))
                self.assertEqual(len(model.calls), 2)

    def test_local_checks_require_cited_supporting_facts(self):
        case, records = evidence_case(
            ends=("Unsupported action",), expected_connection=None, inline_result="Unrecognized result",
        )
        self.assertEqual(case.next_check_id, "review_inline_result")
        self.assertEqual([item.id for item in case.evidence], ["r001"])
        case = case.model_copy(update={"next_check": TRIAGE_CHECK_TEXT["review_connection_end_action"]})
        model = FakeModel(
            tool_call("read_evidence", {"record_id": "r001"}),
            handoff(check="review_connection_end_action", guidance_ids=()),
        )

        result = run_investigation(case, records, self.corpus, RELEASE, model)

        self.assertEqual((result.mode, result.reason), ("rules_fallback", "invalid_handoff"))
        self.assertEqual(result.next_check, case.next_check)
        self.assertEqual(model.calls[-1][2]["properties"]["check"]["enum"], ["review_cited_records"])
        self.assertEqual(model.calls[-1][2]["properties"]["evidence_ids"]["items"]["enum"], ["r001"])

    def test_snort_only_mismatch_can_use_guidance_despite_uncited_conflicting_ends(self):
        case, records = evidence_case(
            ends=("Allow", "Block"), expected_connection=None, inline_result="Alert",
        )
        self.assertEqual(case.next_check_id, "verify_rule_action")
        self.assertEqual([item.id for item in case.evidence], ["r001"])
        model = FakeModel(
            tool_call("search_guidance", {"query": "Snort Alert rule action inspection mode"}),
            handoff(check="verify_rule_action"),
        )

        result = run_investigation(case, records, self.corpus, RELEASE, model)

        self.assertEqual((result.mode, result.reason), ("assisted", "model_assisted"))
        self.assertEqual(result.case, case)
        self.assertEqual(result.next_check_id, "verify_rule_action")
        self.assertEqual(result.evidence_ids, ("r001",))
        self.assertEqual([passage.id for passage in result.guidance], [INSPECTION_PASSAGE])
        for messages, _, _ in model.calls:
            self.assertNotIn("r002", json.dumps(messages))
            self.assertNotIn("r003", json.dumps(messages))

    def test_ambiguous_evidence_preserves_specific_check_and_skips_the_model(self):
        scenarios = (
            ({"ends": ("Allow", "Block")}, "compare_end_actions"),
            ({"repeated_intrusion": True}, "narrow_test_window"),
        )
        for options, check in scenarios:
            for fixed_lookup in (False, True):
                with self.subTest(options=options, fixed_lookup=fixed_lookup):
                    case, records = evidence_case(**options)
                    model = FakeModel()

                    result = run_investigation(case, records, self.corpus, RELEASE, model, fixed_lookup=fixed_lookup)

                    self.assertEqual((result.mode, result.reason), ("rules_fallback", "ambiguous_case_evidence"))
                    self.assertEqual(result.case, case)
                    self.assertEqual(result.next_check_id, check)
                    self.assertEqual(result.next_check, case.next_check)
                    self.assertEqual((result.evidence_ids, result.guidance, result.steps), ((), (), ()))
                    self.assertEqual(result.usage.model_calls, 0)
                    self.assertEqual(model.calls, [])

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
