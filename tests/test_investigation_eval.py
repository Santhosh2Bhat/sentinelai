import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sentinelai.bedrock_model import ModelError, TokenUsage
from sentinelai.investigation_eval import evaluate_investigations, load_evaluation_set, passes_quality_gate


PROJECT = Path(__file__).resolve().parents[1]


def mismatch_model(query, check, passage, *, snort_result="would_block", record_id="r002"):
    def respond(messages, *, tools=None, output_schema=None):
        if output_schema is not None:
            return {"content": json.dumps({
                "check": check,
                "evidence_ids": [record_id],
                "guidance_ids": [passage],
            })}

        facts = json.loads(messages[-1]["content"])
        observed = {comparison["field"]: comparison["observed"] for comparison in facts["comparisons"]}
        if observed != {"snort_result": snort_result, "connection_result": "allowed"}:
            return {"content": "No tool requested."}

        return {"tool_calls": [{"function": {
            "name": "search_guidance",
            "arguments": {"query": query},
        }}]}

    return SimpleNamespace(model_name="scripted-eval-test", chat=Mock(side_effect=respond))


def contract_model():
    """Script valid protocol replies, without reading the evaluation answer key."""
    def respond(messages, *, tools=None, output_schema=None):
        if output_schema is not None:
            fields = output_schema["properties"]
            return {"content": json.dumps({
                "check": fields["check"]["enum"][0],
                "evidence_ids": fields["evidence_ids"]["items"]["enum"][:1],
                "guidance_ids": fields["guidance_ids"]["items"].get("enum", [])[:1],
            })}
        facts = json.loads(messages[-1]["content"])
        local = facts["local_check"]
        if local["check"] != "review_cited_records":
            function = {"name": "read_evidence", "arguments": {"record_id": local["evidence_ids"][0]}}
        else:
            observed = next(item["observed"] for item in facts["comparisons"] if item["status"] == "mismatch")
            function = {"name": "search_guidance", "arguments": {
                "query": "Snort inspection mode " + observed.replace("_", " "),
            }}
        return {"tool_calls": [{"function": function}]}
    return SimpleNamespace(model_name="scripted-contract-test", chat=Mock(side_effect=respond))


class InvestigationEvaluationTests(unittest.TestCase):
    def test_quality_flag_requires_bedrock_before_provider_import(self):
        script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
from sentinelai.__main__ import main
sys.argv = ["sentinelai", "eval-investigation", "--require-quality"]
raise SystemExit(main())
"""
        process = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(process.returncode, 2)
        self.assertIn("--require-quality requires --bedrock", process.stderr)
        self.assertNotIn("Traceback", process.stderr)

    def test_audit_cli_runs_offline_without_provider_dependencies(self):
        script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
sys.modules["langgraph"] = None
from sentinelai.__main__ import main
sys.argv = ["sentinelai", "eval-investigation", "--suite", "audit", "--json"]
raise SystemExit(main())
"""
        process = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertEqual(report["suite"], "audit")
        self.assertEqual(report["rules"]["total"], 8)
        for metric in ("findings_correct", "evidence_correct", "checks_correct"):
            self.assertEqual(report["rules"][metric], 8)
        original = load_evaluation_set()
        audit = load_evaluation_set("audit")
        self.assertNotEqual(original[2], audit[2])
        self.assertNotEqual(original[3], audit[3])

    def test_cli_rejects_a_deliberately_wrong_rules_next_check(self):
        from sentinelai.__main__ import main
        from sentinelai.checklist import run_checklist
        from sentinelai.triage import TRIAGE_CHECK_TEXT

        def broken_checklist(*args, **kwargs):
            report = run_checklist(*args, **kwargs)
            cases = tuple(
                case.model_copy(update={"next_check": TRIAGE_CHECK_TEXT["review_cited_records"]})
                if case.case_id == "detection-in-prevention" else case for case in report.cases
            )
            return report.model_copy(update={"cases": cases})

        output = StringIO()
        with (
            patch("sentinelai.investigation_eval.run_checklist", side_effect=broken_checklist),
            patch.object(sys, "argv", ["sentinelai", "eval-investigation", "--json"]),
            redirect_stdout(output),
        ):
            self.assertEqual(main(), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["rules"]["findings_correct"], 8)
        self.assertEqual(report["rules"]["evidence_correct"], 8)
        self.assertEqual(report["rules"]["checks_correct"], 7)

    def test_quality_gate_requires_assistance_and_explicit_abstention(self):
        for suite in ("regression", "audit"):
            with self.subTest(suite=suite):
                report = evaluate_investigations(contract_model(), compare_fixed=True, suite=suite)
                self.assertTrue(passes_quality_gate(report))
                for strategy in ("agent", "fixed"):
                    self.assertEqual(report[strategy]["checks_correct"], 8)
                    self.assertEqual(report[strategy]["correct_abstentions"], report[strategy]["abstention_cases"])
                actionable = next(row for row in report["cases"] if not row["expected"]["should_abstain"])
                actionable["agent"]["mode"] = "rules_fallback"
                self.assertFalse(passes_quality_gate(report))
                actionable["agent"]["mode"] = "assisted"
                abstention = next(row for row in report["cases"] if row["expected"]["should_abstain"])
                abstention["fixed"]["correct_abstention"] = False
                self.assertFalse(passes_quality_gate(report))

    def test_quality_cli_rejects_safe_but_unhelpful_fallbacks(self):
        from sentinelai.__main__ import main

        model = SimpleNamespace(model_name="no-tools-test", chat=Mock(return_value={"content": "No tool."}))
        output = StringIO()
        with (
            patch("sentinelai.bedrock_model.BedrockModel", return_value=model),
            patch.object(sys, "argv", [
                "sentinelai", "eval-investigation", "--bedrock", "--require-quality", "--json",
            ]),
            redirect_stdout(output),
        ):
            self.assertEqual(main(), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["agent"]["checks_correct"], 8)
        self.assertEqual(report["agent"]["assisted"], 0)

    def test_audit_free_text_and_labels_never_reach_model_requests(self):
        model = contract_model()
        report = evaluate_investigations(model, compare_fixed=True, suite="audit")
        requests = json.dumps([(call.args, call.kwargs) for call in model.chat.call_args_list])
        fixture = (PROJECT / "sentinelai" / "fixtures" / "investigation-audit-cases.json").read_text()
        for marker in ("SYNTHETIC_SIGNATURE_CANARY_20261218", "SYNTHETIC_REASON_CANARY_20261218"):
            self.assertIn(marker, fixture)
            self.assertNotIn(marker, requests)
        self.assertNotIn("acceptable_checks", requests)
        self.assertNotIn("should_abstain", requests)
        self.assertTrue(passes_quality_gate(report))

    def test_cli_scores_rules_without_loading_provider_dependencies(self):
        script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
sys.modules["langgraph"] = None
from sentinelai.__main__ import main
sys.argv = ["sentinelai", "eval-investigation", "--json"]
raise SystemExit(main())
"""
        process = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertIsNone(report["agent"])
        self.assertIsNone(report.get("fixed"))
        self.assertIsNone(report.get("comparison"))
        self.assertIsNone(report["blocked_reason"])
        self.assertEqual(report["rules"]["total"], len(report["cases"]))
        self.assertGreaterEqual(report["rules"]["total"], 7)
        self.assertEqual(report["rules"]["findings_correct"], report["rules"]["total"])
        self.assertEqual(report["rules"]["checks_correct"], report["rules"]["total"])
        self.assertTrue(all(case["agent"] is None for case in report["cases"]))

    def test_cli_rejects_global_scope_without_bedrock_before_importing_the_provider(self):
        script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
sys.modules["langgraph"] = None
from sentinelai.__main__ import main
sys.argv = ["sentinelai", "eval-investigation", "--inference-scope", "global", "--json"]
raise SystemExit(main())
"""
        process = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )

        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIn("--inference-scope global requires --bedrock", process.stderr)
        self.assertEqual(process.stdout, "")
        self.assertNotIn("Traceback", process.stderr)

    def test_cli_rejects_haiku_without_bedrock_before_importing_the_provider(self):
        script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
sys.modules["langgraph"] = None
from sentinelai.__main__ import main
sys.argv = ["sentinelai", "eval-investigation", "--model", "haiku-4.5", "--json"]
raise SystemExit(main())
"""
        process = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=PROJECT, capture_output=True, text=True, timeout=15,
        )

        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIn("--model haiku-4.5 requires --bedrock", process.stderr)
        self.assertEqual(process.stdout, "")
        self.assertNotIn("Traceback", process.stderr)

    def test_cli_rejects_invalid_models_before_importing_the_provider(self):
        workflows = (
            ["eval-investigation", "--bedrock"],
            [
                "investigate", "--checklist", str(PROJECT / "examples" / "policy-checklist.json"),
                "--file", str(PROJECT / "examples" / "policy-run.jsonl"),
                "--start", "2026-12-03T10:00:00Z", "--end", "2026-12-03T10:05:00Z",
                "--case-id", "branch-a-prevention", "--release", "7.7",
            ],
        )
        for workflow in workflows:
            with self.subTest(command=workflow[0]):
                script = """
import sys
sys.modules["sentinelai.bedrock_model"] = None
sys.modules["langgraph"] = None
from sentinelai.__main__ import main
raise SystemExit(main())
"""
                process = subprocess.run(
                    [sys.executable, "-B", "-c", script, *workflow, "--model", "opus-5"],
                    cwd=PROJECT, capture_output=True, text=True, timeout=15,
                )

                self.assertEqual(process.returncode, 2, process.stderr)
                self.assertIn("argument --model: invalid choice", process.stderr)
                self.assertIn("opus-5.5", process.stderr)
                self.assertIn("haiku-4.5", process.stderr)
                self.assertEqual(process.stdout, "")
                self.assertNotIn("Traceback", process.stderr)

    def test_cli_passes_default_and_selected_models_and_scopes_to_each_bedrock_workflow(self):
        from sentinelai.__main__ import main

        workflows = (
            ["eval-investigation", "--bedrock", "--json"],
            [
                "investigate", "--checklist", str(PROJECT / "examples" / "policy-checklist.json"),
                "--file", str(PROJECT / "examples" / "policy-run.jsonl"),
                "--start", "2026-12-03T10:00:00Z", "--end", "2026-12-03T10:05:00Z",
                "--case-id", "branch-a-prevention", "--release", "7.7", "--json",
            ],
        )
        for workflow in workflows:
            for scope, flags in (("us", []), ("global", ["--inference-scope", "global"])):
                for model_choice, model_flags in (
                    ("opus-5.5", []), ("opus-5.5", ["--model", "opus-5.5"]),
                    ("haiku-4.5", ["--model", "haiku-4.5"]),
                ):
                    with self.subTest(command=workflow[0], scope=scope, model_flags=model_flags):
                        profile = (
                            "anthropic.claude-opus-5-5" if model_choice == "opus-5.5"
                            else "anthropic.claude-haiku-4-5-20251001-v1:0"
                        )
                        model = SimpleNamespace(
                            model_name=f"{scope}.{profile}",
                            chat=Mock(return_value={"content": "No tool requested."}),
                        )
                        output = StringIO()
                        with (
                            patch("sentinelai.bedrock_model.BedrockModel", return_value=model) as constructor,
                            patch.object(sys, "argv", ["sentinelai", *workflow, *flags, *model_flags]),
                            redirect_stdout(output),
                        ):
                            self.assertEqual(main(), 0)

                        constructor.assert_called_once_with(model=model_choice, inference_scope=scope)
                        self.assertEqual(json.loads(output.getvalue())["model"], model.model_name)
                        self.assertTrue(model.chat.called)

    def test_counts_a_supported_handoff_and_keeps_fallback_separate(self):
        model = mismatch_model(
            "Snort effective Block rule action and inspection mode", "verify_rule_action", "fmc-77-inspection-mode",
            snort_result="alert_only", record_id="r001",
        )
        report = evaluate_investigations(model)
        case = next(row for row in report["cases"] if row["case_id"] == "alert-instead-of-block")

        self.assertTrue(case["rules"]["check_correct"])
        self.assertEqual(case["rules"]["next_check_id"], "verify_rule_action")
        self.assertEqual(case["agent"]["mode"], "assisted")
        self.assertEqual(case["agent"]["next_check_id"], "verify_rule_action")
        self.assertTrue(case["agent"]["check_correct"])
        self.assertEqual(report["agent"]["unsupported_citations"], 0)
        self.assertEqual(report["agent"]["assisted"], 1)
        self.assertGreater(report["agent"]["fallback"], 0)
        self.assertEqual(report["agent"]["model_calls"], model.chat.call_count)

    def test_scores_genuine_but_irrelevant_guidance_as_unsupported(self):
        model = mismatch_model(
            "correlate complete connection identity device uuid first packet time",
            "verify_connection_identity",
            "fmc-77-connection-identity",
        )
        report = evaluate_investigations(model, compare_fixed=True)
        case = next(row for row in report["cases"] if row["case_id"] == "detection-in-prevention")

        self.assertEqual(case["agent"]["mode"], "assisted")
        self.assertFalse(case["agent"]["check_correct"])
        self.assertFalse(case["agent"]["supported_citations"])
        self.assertTrue(case["agent"]["baseline_preserved"])
        self.assertEqual(report["agent"]["unsupported_citations"], 1)
        self.assertEqual(case["fixed"]["mode"], "rules_fallback")
        self.assertTrue(case["fixed"]["check_correct"])
        self.assertEqual(report["comparison"]["fixed_only_correct"], 1)

    def test_fixed_retrieval_and_agent_share_the_scoped_handoff_with_different_call_counts(self):
        model = mismatch_model(
            "Snort Would Block Detection inspection mode", "verify_inspection_mode", "fmc-77-inspection-mode",
        )
        respond = model.chat.side_effect

        def respond_with_usage(messages, *, tools=None, output_schema=None):
            response = respond(messages, tools=tools, output_schema=output_schema)
            response["usage"] = (
                TokenUsage(input_tokens=4, output_tokens=1) if tools is not None
                else TokenUsage(input_tokens=12, output_tokens=2)
            )
            return response

        model.chat.side_effect = respond_with_usage
        report = evaluate_investigations(model, compare_fixed=True)
        cases = {row["case_id"]: row for row in report["cases"]}
        case = cases["detection-in-prevention"]

        for name, calls, input_tokens, output_tokens in (("fixed", 1, 12, 2), ("agent", 2, 16, 3)):
            with self.subTest(name=name):
                score = case[name]
                self.assertEqual(score["mode"], "assisted")
                self.assertEqual(score["status"], case["rules"]["status"])
                self.assertEqual(score["observed"], case["rules"]["observed"])
                self.assertTrue(score["baseline_preserved"])
                self.assertTrue(score["check_correct"])
                self.assertTrue(score["supported_citations"])
                self.assertEqual(score["recommendation_evidence_ids"], ("r002",))
                self.assertEqual(score["guidance_ids"], ("fmc-77-inspection-mode",))
                self.assertEqual((score["model_calls"], score["calls_with_usage"]), (calls, calls))
                self.assertEqual((score["input_tokens"], score["output_tokens"]), (input_tokens, output_tokens))

        handoff_calls = []
        for call in model.chat.call_args_list:
            schema = call.kwargs.get("output_schema")
            if schema is None:
                continue
            messages = call.args[0]
            context = json.loads(messages[-1]["content"])
            if context["verified_case"]["available_evidence_ids"] == ["r002", "r003"]:
                handoff_calls.append((messages[0], schema))
                self.assertTrue(all(
                    passage["release"] == case["release"] for passage in context["tool_result"]["guidance"]
                ))
        self.assertEqual(len(handoff_calls), 2)
        self.assertEqual(handoff_calls[0][0], handoff_calls[1][0])
        for _, schema in handoff_calls:
            self.assertEqual(schema["properties"]["evidence_ids"]["items"]["enum"], ["r002", "r003"])
            self.assertIn("fmc-77-inspection-mode", schema["properties"]["guidance_ids"]["items"]["enum"])

        self.assertEqual(report["fixed"]["evaluated"], report["agent"]["evaluated"])
        self.assertEqual(report["fixed"]["evaluated"], report["rules"]["total"])
        self.assertEqual(report["fixed"]["model_calls"] + report["agent"]["model_calls"], model.chat.call_count)
        self.assertEqual(report["comparison"], {
            "paired_cases": report["rules"]["total"],
            "fixed_checks_correct": report["fixed"]["checks_correct"],
            "agent_checks_correct": report["agent"]["checks_correct"],
            "agent_only_correct": 0,
            "fixed_only_correct": 0,
        })

        for case_id, reason in (
            ("enforced-duplicate-end", "not_required"),
            ("no-in-window-intrusion", "no_case_evidence"),
        ):
            for name in ("fixed", "agent"):
                with self.subTest(case_id=case_id, name=name):
                    score = cases[case_id][name]
                    self.assertEqual(score["reason"], reason)
                    self.assertEqual(score["model_calls"], 0)
                    self.assertTrue(score["correct_abstention"])

    def test_fixed_retrieval_and_agent_reject_a_nonmatching_record(self):
        model = mismatch_model(
            "Snort Would Block Detection inspection mode",
            "verify_inspection_mode", "fmc-77-inspection-mode", record_id="r004",
        )
        report = evaluate_investigations(model, compare_fixed=True)
        case = next(row for row in report["cases"] if row["case_id"] == "detection-in-prevention")

        for name in ("fixed", "agent"):
            with self.subTest(name=name):
                score = case[name]
                self.assertEqual(score["mode"], "rules_fallback")
                self.assertEqual(score["reason"], "invalid_handoff")
                self.assertEqual(score["recommendation_evidence_ids"], ())
                self.assertEqual(score["guidance_ids"], ())
                self.assertTrue(score["baseline_preserved"])

    def test_comparison_uses_answer_key_only_for_scoring(self):
        case_id = "detection-in-prevention"
        rubric_marker = "private-review-answer"
        dataset, answers, dataset_hash, key_hash = load_evaluation_set()
        overridden = {
            **answers,
            case_id: answers[case_id].model_copy(update={"acceptable_checks": (rubric_marker,)}),
        }
        model = mismatch_model(
            "Snort Would Block Detection inspection mode", "verify_inspection_mode", "fmc-77-inspection-mode",
        )
        with patch("sentinelai.investigation_eval.load_evaluation_set",
                   return_value=(dataset, overridden, dataset_hash, key_hash)):
            report = evaluate_investigations(model, compare_fixed=True)

        case = next(row for row in report["cases"] if row["case_id"] == case_id)
        self.assertEqual(case["expected"]["acceptable_checks"], [rubric_marker])
        for name in ("fixed", "agent"):
            with self.subTest(name=name):
                self.assertEqual(case[name]["mode"], "assisted")
                self.assertEqual(case[name]["next_check_id"], "verify_inspection_mode")
                self.assertFalse(case[name]["check_correct"])
        for call in model.chat.call_args_list:
            self.assertNotIn(rubric_marker, json.dumps((call.args, call.kwargs)))

    def test_aggregates_usage_only_from_calls_that_report_it(self):
        model = mismatch_model(
            "Snort Would Block Detection inspection mode", "verify_inspection_mode", "fmc-77-inspection-mode",
        )
        respond = model.chat.side_effect

        def respond_with_partial_usage(messages, *, tools=None, output_schema=None):
            response = respond(messages, tools=tools, output_schema=output_schema)
            if tools is not None:
                response["usage"] = TokenUsage(input_tokens=12, output_tokens=4)
            return response

        model.chat.side_effect = respond_with_partial_usage
        report = evaluate_investigations(model)
        assisted = next(row["agent"] for row in report["cases"] if row["case_id"] == "detection-in-prevention")
        fallback = next(row["agent"] for row in report["cases"] if row["case_id"] == "alert-instead-of-block")

        self.assertEqual(assisted["mode"], "assisted")
        self.assertEqual((assisted["model_calls"], assisted["calls_with_usage"]), (2, 1))
        self.assertEqual((assisted["input_tokens"], assisted["output_tokens"]), (12, 4))
        self.assertEqual(fallback["mode"], "rules_fallback")
        self.assertEqual((fallback["model_calls"], fallback["calls_with_usage"]), (1, 1))
        self.assertEqual((fallback["input_tokens"], fallback["output_tokens"]), (12, 4))

        agent = report["agent"]
        self.assertEqual(agent["model_calls"], model.chat.call_count)
        self.assertEqual(agent["calls_with_usage"], model.chat.call_count - 1)
        self.assertEqual(agent["input_tokens"], agent["calls_with_usage"] * 12)
        self.assertEqual(agent["output_tokens"], agent["calls_with_usage"] * 4)

    def test_systemic_credentials_failure_does_not_trigger_more_model_calls(self):
        for compare_fixed in (False, True):
            with self.subTest(compare_fixed=compare_fixed):
                model = SimpleNamespace(
                    model_name="scripted-eval-test",
                    chat=Mock(side_effect=ModelError("Private test error.", reason="aws_credentials_rejected")),
                )
                report = evaluate_investigations(model, compare_fixed=compare_fixed)

                self.assertEqual(report["blocked_reason"], "aws_credentials_rejected")
                paths = ("agent", "fixed") if compare_fixed else ("agent",)
                summaries = [report[name] for name in paths]
                self.assertEqual(sum(summary["model_calls"] for summary in summaries), 1)
                for summary in summaries:
                    self.assertEqual(summary["assisted"], 0)
                    self.assertEqual(summary["calls_with_usage"], 0)
                    self.assertEqual(summary["input_tokens"], 0)
                    self.assertEqual(summary["output_tokens"], 0)
                self.assertEqual(report["rules"]["findings_correct"], report["rules"]["total"])
                self.assertNotIn("Private test error.", json.dumps(report))
                model.chat.assert_called_once()
                if compare_fixed:
                    self.assertEqual(report["comparison"], {
                        "paired_cases": 1,
                        "fixed_checks_correct": 1,
                        "agent_checks_correct": 1,
                        "agent_only_correct": 0,
                        "fixed_only_correct": 0,
                    })
