import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from sentinelai.__main__ import main
from sentinelai.adaptive_evaluation import evaluate_policy, load_policy_suite, policy_quality_passed
from sentinelai.adaptive_reference import ReferencePolicyModel
from sentinelai.adaptive_run_store import RunJournal
from sentinelai.records import InputError


ROOT = Path(__file__).resolve().parents[1]


class AdaptiveCliTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.directory / "case.sqlite3"

    def cli(self, *args, model=None):
        stdout, stderr = StringIO(), StringIO()
        with patch.object(sys, "argv", ["sentinelai", *args]), redirect_stdout(stdout), redirect_stderr(stderr):
            with patch("sentinelai.bedrock_model.BedrockModel", return_value=model) as provider:
                try:
                    code = main()
                except SystemExit as error:
                    code = error.code
        return code, stdout.getvalue(), stderr.getvalue(), provider

    def test_development_contract_evaluation_passes_without_cloud_claims(self):
        report = evaluate_policy(suite="dev")
        self.assertTrue(policy_quality_passed(report))
        self.assertEqual(report["execution"], "offline_reference")
        self.assertEqual(report["model"], "reference-controller-no-llm")
        self.assertEqual(report["total"], 4)
        for strategy in ("adaptive", "fixed"):
            self.assertEqual(report[strategy]["outcomes_correct"], 4)
            self.assertEqual(report[strategy]["evidence_covered"], 4)
            self.assertEqual(report[strategy]["calls_with_usage"], 0)
        self.assertNotEqual(report["adaptive"]["model_calls"], report["fixed"]["model_calls"])

    def test_strict_gate_rejects_safe_early_unknown_and_missing_support(self):
        model = ReferencePolicyModel()
        original = model.chat

        def stop_early(messages, *, tools=None, output_schema=None):
            event = json.loads(messages[-1]["content"])["observations"][0]["refs"][0]
            return {"tool_calls": [{"function": {"name": "finish", "arguments": {
                "outcome": "insufficient_evidence", "event_ids": [event], "artifact_ids": [], "guidance_ids": [],
            }}}]}

        model.chat = stop_early
        report = evaluate_policy(model, suite="dev", compare_fixed=False)
        self.assertFalse(report["quality_passed"])
        self.assertTrue(all(row["adaptive"]["result"]["reason"] == "verified_handoff" for row in report["cases"]))
        model.chat = original

    def test_live_cli_journal_reuses_cached_result_without_a_second_inference(self):
        model = ReferencePolicyModel()
        model.chat = Mock(wraps=model.chat)
        args = ["investigate-policy", "--example", "c047", "--run-state", str(self.path), "--json"]
        code, stdout, stderr, _ = self.cli(*args, model=model)
        self.assertEqual(code, 0, stderr)
        first = json.loads(stdout)
        calls = model.chat.call_count
        self.assertGreater(calls, 1)
        self.assertEqual(RunJournal(self.path).read().status, "completed")
        model.chat.side_effect = AssertionError("A cached result must not repeat inference")
        code, stdout, stderr, _ = self.cli(*args, "--resume", model=model)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout), first)
        self.assertEqual(model.chat.call_count, calls)
        code, stdout, stderr, _ = self.cli(*args, "--resume", "--strategy", "fixed", model=model)
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("context", stderr.lower())
        self.assertEqual(model.chat.call_count, calls)

    def test_metadata_and_reconciliation_need_no_provider_and_expose_no_payload(self):
        journal = RunJournal(self.path)
        journal.create("a" * 64, {"private": "private-payload-canary"}, "offline-test")
        lease = journal.claim("a" * 64, now=1)
        journal.begin_model(lease, {"model_calls": 1, "private": "private-payload-canary"}, now=2)
        code, stdout, stderr, provider = self.cli(
            "policy-run-status", "--run-state", str(self.path),
        )
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("private-payload-canary", stdout)
        provider.assert_not_called()
        code, stdout, stderr, provider = self.cli(
            "recover-policy-run", "--run-state", str(self.path), "--note", "Reviewed unknown request",
        )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIsNotNone(journal.read().pending_attempt_id)
        code, stdout, stderr, provider = self.cli(
            "recover-policy-run", "--run-state", str(self.path), "--note", "Reviewed unknown request",
            "--acknowledge-possible-repeat",
        )
        self.assertEqual(code, 0, stderr)
        metadata = json.loads(stdout)
        self.assertEqual(metadata["status"], "ready")
        self.assertEqual(metadata["unknown_usage_attempts"], 1)
        self.assertNotIn("Reviewed unknown request", stdout)
        self.assertNotIn("private-payload-canary", stdout)
        provider.assert_not_called()

    def test_status_subprocess_works_without_agent_dependencies(self):
        RunJournal(self.path).create("a" * 64, {}, "offline-test")
        script = """
import sys
sys.modules['sentinelai.bedrock_model'] = None
sys.modules['langgraph'] = None
from sentinelai.__main__ import main
raise SystemExit(main())
"""
        process = subprocess.run([
            sys.executable, "-B", "-c", script, "policy-run-status", "--run-state", str(self.path),
        ], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)["status"], "ready")

    def test_unknown_example_or_mixed_inputs_cannot_create_a_run(self):
        for flags in (["--example", "not-a-case"], ["--example", "c047", "--case-id", "another"]):
            code, stdout, stderr, provider = self.cli(
                "investigate-policy", *flags, "--run-state", str(self.path),
            )
            self.assertEqual(code, 2, stderr)
            self.assertEqual(stdout, "")
            self.assertFalse(self.path.exists())
            provider.assert_not_called()

    def test_suite_names_are_fixed_and_frozen_files_have_distinct_hashes(self):
        _, _, hashes = load_policy_suite("dev")
        self.assertNotEqual(*hashes)
        for suite in ("../holdout", "/tmp/cases", "unknown"):
            with self.assertRaises(InputError):
                load_policy_suite(suite)

    def test_corrupt_cached_result_is_rejected_before_any_private_output(self):
        from sentinelai.adaptive_evaluation import prepare_policy_case
        from sentinelai.adaptive_investigation import adaptive_fingerprint
        from sentinelai.guidance import load_corpus
        dataset, _, _ = load_policy_suite("dev")
        item = dataset.cases[0]
        case, records = prepare_policy_case(item, dataset.window)
        model = ReferencePolicyModel()
        model.chat = Mock(side_effect=AssertionError("Corrupt cache must not invoke the provider"))
        fingerprint = adaptive_fingerprint(case, records, load_corpus(), item.release, item.context, model.model_name)
        journal = RunJournal(self.path)
        journal.create(fingerprint, {}, model.model_name)
        journal.finish(journal.claim(fingerprint), {}, {"private_extra": "CACHE_CANARY"})
        code, stdout, stderr, _ = self.cli(
            "investigate-policy", "--example", item.id, "--run-state", str(self.path), "--resume", "--json", model=model,
        )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertNotIn("CACHE_CANARY", stderr)
        self.assertNotIn("Traceback", stderr)
        model.chat.assert_not_called()

    def test_saved_observation_cannot_inject_private_fields_into_a_replayed_result(self):
        model = ReferencePolicyModel()
        model.chat = Mock(wraps=model.chat)
        args = ["investigate-policy", "--example", "c047", "--run-state", str(self.path), "--json"]
        code, _, stderr, _ = self.cli(*args, model=model)
        self.assertEqual(code, 0, stderr)
        with sqlite3.connect(self.path) as database:
            payload = json.loads(database.execute("SELECT payload FROM adaptive_run WHERE id=1").fetchone()[0])
            payload["result"]["observations"][0]["data"]["operator_note"] = "PRIVATE_OBSERVATION_CANARY"
            database.execute("UPDATE adaptive_run SET payload=? WHERE id=1", (json.dumps(payload),))
        calls = model.chat.call_count
        model.chat.side_effect = AssertionError("A poisoned result must not invoke a model")
        code, stdout, stderr, _ = self.cli(*args, "--resume", model=model)
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertNotIn("PRIVATE_OBSERVATION_CANARY", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(model.chat.call_count, calls)
