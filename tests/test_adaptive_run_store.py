import copy
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sentinelai.adaptive_run_store import (
    MAX_STATE_BYTES,
    JournalSession,
    LeaseConflict,
    ReconciliationRequired,
    RunJournal,
)
from sentinelai.records import InputError


FINGERPRINT = "a" * 64
ROOT = Path(__file__).resolve().parents[1]
CRASH_WORKER = """
import os
import sys
from sentinelai.adaptive_run_store import RunJournal
journal = RunJournal(sys.argv[1])
phase = sys.argv[2]
journal.create('a' * 64, {'model_calls': 0, 'observations': []}, 'offline-test')
lease = journal.claim('a' * 64, lease_seconds=10, now=100)
attempt = journal.begin_model(lease, {'model_calls': 1, 'observations': []}, now=101)
if phase == 'after_begin':
    os._exit(70)
state = {'model_calls': 1, 'observations': [],
         'pending_action': {'name': 'read_evidence', 'arguments': {'record_id': 'r001'}},
         'usage': {'input_tokens': 23, 'output_tokens': 5}}
journal.finish_model(lease, attempt, state, usage_reported=True, now=102)
if phase == 'after_model':
    os._exit(70)
state.update(observations=[{'record_id': 'r001', 'action': 'block'}], pending_action=None)
journal.save(lease, state, now=103)
if phase == 'after_read':
    os._exit(70)
journal.finish(lease, state, {'reason': 'complete', 'model_calls': 1}, now=104)
os._exit(70)
"""
CLAIM_WORKER = """
import sys
from sentinelai.adaptive_run_store import LeaseConflict, RunJournal
try:
    RunJournal(sys.argv[1]).claim('a' * 64, now=100)
except LeaseConflict:
    print('blocked')
else:
    print('claimed')
"""


def run_investigation(model, session):
    from sentinelai.adaptive_investigation import run_adaptive_investigation
    from sentinelai.checklist import Checklist, RunWindow, run_checklist
    from sentinelai.guidance import load_corpus
    from sentinelai.policy_context import PolicyContext
    from sentinelai.records import validate_records

    records = validate_records([("record 1", {
        "timestamp": "2026-12-18T10:00:01Z", "event_type": "intrusion",
        "device_uuid": "synthetic-test-device", "sid": 8123, "inline_result": "Would Block",
    })])
    checklist = Checklist.model_validate({
        "schema_version": "1", "id": "synthetic-checklist", "cases": [{
            "id": "synthetic-case", "device_uuid": "synthetic-test-device", "sid": 8123,
            "expected_snort": "block",
        }],
    })
    window = RunWindow(start="2026-12-18T10:00:00Z", end="2026-12-18T10:01:00Z")
    case = run_checklist(checklist, records, window).cases[0]
    return run_adaptive_investigation(case, records, load_corpus(), "7.7", model, PolicyContext(), journal=session)


class AdaptiveRunStoreTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.scratch / "run.sqlite3"
        self.journal = RunJournal(self.path)

    def create(self, state=None, model="offline-test"):
        return self.journal.create(FINGERPRINT, {} if state is None else state, model)

    def claim(self, **kwargs):
        return self.journal.claim(FINGERPRINT, **kwargs)

    def test_create_is_exclusive_private_and_stably_identified(self):
        original = self.create({"model_calls": 0})

        self.assertEqual(str(uuid.UUID(original.run_id)), original.run_id)
        self.assertEqual((original.status, original.version), ("ready", 0))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        with self.path.open("rb") as stream:
            self.assertEqual(stream.read(16), b"SQLite format 3\0")
        with self.assertRaises(InputError):
            self.create({"replaced": True})
        reopened = RunJournal(self.path).read(FINGERPRINT)
        self.assertEqual(reopened, original)

    def test_full_flow_commits_response_before_tool_and_reuses_completed_result(self):
        self.create()
        lease = self.claim(now=100)
        attempt = self.journal.begin_model(lease, {"model_calls": 1}, now=101)
        pending = RunJournal(self.path).read()
        self.assertEqual(pending.pending_attempt_id, attempt)
        self.assertEqual(pending.attempts[0]["usage_status"], "unknown")
        response = {"model_calls": 1, "pending_action": {"name": "read_evidence"}, "usage": {"input_tokens": 7, "output_tokens": 1}}
        self.journal.finish_model(lease, attempt, response, usage_reported=True, now=102)
        self.assertEqual(RunJournal(self.path).read().state, response)
        state = {**response, "pending_action": None, "observations": [{"id": "r001"}]}
        self.journal.save(lease, state, now=103)
        result = {"reason": "complete", "model_calls": 1}
        completed = self.journal.finish(lease, state, result, now=104)

        self.assertEqual(completed.result, result)
        self.assertEqual(completed.attempts[0]["status"], "completed")
        self.assertEqual(completed.attempts[0]["usage_status"], "reported")
        self.assertEqual(completed.metadata()["unknown_usage_attempts"], 0)
        self.assertEqual(completed.metadata()["uncertain_outcome_attempts"], 0)
        self.assertIsNone(completed.pending_attempt_id)
        self.assertIsNone(completed.lease_expires_at)
        reopened = RunJournal(self.path)
        cached = reopened.claim(FINGERPRINT, now=1000)
        self.assertEqual(cached.snapshot, completed)
        self.assertIsNone(cached.token)
        with self.assertRaises(LeaseConflict):
            reopened.begin_model(cached, {}, now=1000)
        self.assertEqual(reopened.read().version, completed.version)

    def test_subprocess_crash_recovery_at_each_commit_boundary(self):
        for phase in ("after_begin", "after_model", "after_read", "after_complete"):
            with self.subTest(phase=phase):
                path = self.scratch / f"{phase}.sqlite3"
                child = subprocess.run([sys.executable, "-c", CRASH_WORKER, str(path), phase], cwd=ROOT, capture_output=True, text=True, timeout=20)
                self.assertEqual(child.returncode, 70, child.stderr)
                reopened = RunJournal(path)
                if phase == "after_begin":
                    with self.assertRaises(ReconciliationRequired):
                        reopened.claim(FINGERPRINT, now=1000)
                    blocked = RunJournal(path).read()
                    self.assertEqual(blocked.status, "needs_reconciliation")
                    self.assertEqual(blocked.state, {"model_calls": 1, "observations": []})
                    self.assertIsNotNone(blocked.pending_attempt_id)
                    continue
                lease = reopened.claim(FINGERPRINT, now=1000)
                state = lease.snapshot.state
                self.assertEqual(state["model_calls"], 1)
                self.assertEqual(state["usage"], {"input_tokens": 23, "output_tokens": 5})
                self.assertEqual(len(lease.snapshot.attempts), 1)
                self.assertEqual(lease.snapshot.attempts[0]["status"], "completed")
                if phase == "after_model":
                    self.assertEqual(state["pending_action"]["name"], "read_evidence")
                    self.assertEqual(state["observations"], [])
                else:
                    self.assertIsNone(state["pending_action"])
                    self.assertEqual(state["observations"], [{"record_id": "r001", "action": "block"}])
                if phase == "after_complete":
                    self.assertEqual(lease.snapshot.status, "completed")
                    self.assertEqual(lease.snapshot.result, {"reason": "complete", "model_calls": 1})
                else:
                    self.assertEqual(lease.snapshot.status, "running")

    def test_only_one_thread_can_claim(self):
        self.create()
        barrier = Barrier(2, timeout=5)

        def claim():
            barrier.wait()
            try:
                RunJournal(self.path).claim(FINGERPRINT, now=100)
                return True
            except LeaseConflict:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(claim) for _ in range(2)]
            self.assertEqual(sorted(attempt.result(timeout=10) for attempt in attempts), [False, True])

    def test_only_one_process_can_claim(self):
        self.create()
        children = [subprocess.Popen([sys.executable, "-c", CLAIM_WORKER, str(self.path)], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
        outputs = []
        for child in children:
            stdout, stderr = child.communicate(timeout=20)
            self.assertEqual(child.returncode, 0, stderr)
            outputs.append(stdout.strip())
        self.assertEqual(sorted(outputs), ["blocked", "claimed"])

    def test_expired_lease_without_pending_model_resumes_completed_step(self):
        self.create({"model_calls": 0})
        old = self.claim(lease_seconds=10, now=100)
        self.journal.save(old, {"observations": [{"id": "r001"}]}, now=101)
        with self.assertRaises(LeaseConflict):
            self.journal.renew(old, now=111)
        new = RunJournal(self.path).claim(FINGERPRINT, lease_seconds=10, now=111)
        self.assertNotEqual(new.token, old.token)
        self.assertEqual(new.snapshot.state, {"observations": [{"id": "r001"}]})
        mutations = [
            lambda: self.journal.renew(old, now=112),
            lambda: self.journal.save(old, {"overwrite": True}, now=112),
            lambda: self.journal.begin_model(old, {}, now=112),
            lambda: self.journal.finish_model(old, str(uuid.uuid4()), {}, now=112),
            lambda: self.journal.finish(old, {}, {}, now=112),
        ]
        for mutate in mutations:
            with self.assertRaises(LeaseConflict):
                mutate()
        self.assertEqual(self.journal.read().state, new.snapshot.state)

    def test_version_cas_rejects_an_older_copy_of_same_lease(self):
        self.create()
        current = self.claim(now=100)
        stale = copy.deepcopy(current)
        saved = self.journal.save(current, {"step": 1}, now=101)
        with self.assertRaises(LeaseConflict):
            self.journal.save(stale, {"step": 0}, now=102)
        self.assertEqual(self.journal.read(), saved)

    def test_current_owner_can_renew_and_each_write_extends_lease(self):
        self.create()
        lease = self.claim(lease_seconds=10, now=100)
        self.journal.renew(lease, now=109)
        self.assertEqual(lease.snapshot.lease_expires_at, 119)
        attempt = self.journal.begin_model(lease, {}, now=118)
        self.assertEqual(lease.snapshot.lease_expires_at, 128)
        self.journal.finish_model(lease, attempt, {}, now=127)
        self.assertEqual(lease.snapshot.lease_expires_at, 137)
        with self.assertRaises(LeaseConflict):
            RunJournal(self.path).claim(FINGERPRINT, now=130)
        self.journal.save(lease, {"step": 1}, now=136)
        self.assertEqual(lease.snapshot.lease_expires_at, 146)

    def test_expired_model_cannot_commit_even_before_reclaim(self):
        self.create()
        lease = self.claim(lease_seconds=10, now=100)
        attempt = self.journal.begin_model(lease, {"model_calls": 1}, now=101)
        with self.assertRaises(LeaseConflict):
            self.journal.finish_model(lease, attempt, {"lost": True}, now=111)
        with self.assertRaises(ReconciliationRequired):
            self.claim(now=112)
        self.assertEqual(self.journal.read().state, {"model_calls": 1})

    def test_pending_model_blocks_tool_save_completion_and_second_call(self):
        self.create()
        lease = self.claim(now=100)
        attempt = self.journal.begin_model(lease, {}, now=101)
        for operation in (
            lambda: self.journal.save(lease, {}, now=102),
            lambda: self.journal.finish(lease, {}, {}, now=102),
            lambda: self.journal.begin_model(lease, {}, now=102),
        ):
            with self.assertRaises(ReconciliationRequired):
                operation()
        with self.assertRaises(LeaseConflict):
            self.journal.finish_model(lease, str(uuid.uuid4()), {}, now=102)
        with self.assertRaises(LeaseConflict):
            self.claim(now=102)
        self.journal.finish_model(lease, attempt, {"error": "invalid_response"}, now=102)
        self.assertEqual(self.journal.read().attempts[0]["status"], "completed")

    def test_reconciliation_requires_acknowledgement_note_and_expiry(self):
        self.create()
        lease = self.claim(lease_seconds=10, now=100)
        attempt = self.journal.begin_model(lease, {"model_calls": 1}, now=101)
        with self.assertRaises(LeaseConflict):
            self.journal.reconcile(FINGERPRINT, "checked provider", True, now=102)
        for note, acknowledgement in (("", True), ("  ", True), ("checked", False), ("checked", 1), ("line\nbreak", True), ("x" * 1025, True)):
            with self.assertRaises(InputError):
                self.journal.reconcile(FINGERPRINT, note, acknowledgement, now=112)
        with self.assertRaises(ReconciliationRequired):
            self.claim(now=112)
        with self.assertRaises(ReconciliationRequired):
            self.claim(now=113)
        ready = self.journal.reconcile(FINGERPRINT, "operator reviewed possible charge", True, now=114)

        self.assertEqual(ready.status, "ready")
        self.assertEqual(ready.state, {"model_calls": 1})
        self.assertIsNone(ready.pending_attempt_id)
        self.assertEqual(ready.attempts[0]["attempt_id"], attempt)
        self.assertEqual(ready.attempts[0]["status"], "unknown")
        self.assertEqual(ready.attempts[0]["usage_status"], "unknown")
        self.assertEqual(ready.audit[0]["attempt_id"], attempt)
        with self.assertRaises(InputError):
            self.journal.reconcile(FINGERPRINT, "repeat approval", True, now=115)
        self.assertEqual(self.journal.read(), ready)
        retry = self.claim(now=115)
        retried_attempt = self.journal.begin_model(retry, {"model_calls": 2}, now=116)
        self.assertNotEqual(attempt, retried_attempt)
        self.journal.finish_model(retry, retried_attempt, {"model_calls": 2}, now=117)
        self.assertEqual(self.journal.read().metadata()["unknown_usage_attempts"], 2)
        self.assertEqual(self.journal.read().metadata()["uncertain_outcome_attempts"], 1)

    def test_direct_reconciliation_after_crash_does_not_require_a_failed_claim(self):
        self.create()
        lease = self.claim(lease_seconds=10, now=100)
        self.journal.begin_model(lease, {}, now=101)
        ready = RunJournal(self.path).reconcile(FINGERPRINT, "provider outcome uncertain", True, now=112)
        self.assertEqual(ready.status, "ready")
        with self.assertRaises(LeaseConflict):
            self.journal.renew(lease, now=112)

    def test_context_change_never_consumes_or_reconciles_the_run(self):
        original = self.create()
        for fingerprint in ("b" * 64, "not-a-fingerprint", "A" * 64, "a" * 64 + "\n"):
            with self.subTest(fingerprint=fingerprint):
                for operation in (
                    lambda: self.journal.read(fingerprint),
                    lambda: self.journal.claim(fingerprint, now=100),
                    lambda: self.journal.reconcile(fingerprint, "note", True, now=100),
                ):
                    with self.assertRaises(InputError):
                        operation()
                self.assertEqual(self.journal.read(), original)

    def test_json_and_history_are_bounded_without_partial_updates(self):
        for invalid in ({"huge": "x" * MAX_STATE_BYTES}, {"nan": float("nan")}, {1: "integer key"}, {"bytes": b"raw"}):
            with self.assertRaises(InputError):
                self.create(invalid)
            self.assertFalse(self.path.exists())
        self.create()
        lease = self.claim(now=100)
        before = self.journal.read()
        with self.assertRaises(InputError):
            self.journal.save(lease, {"huge": "x" * MAX_STATE_BYTES}, now=101)
        self.assertEqual(self.journal.read(), before)
        with patch("sentinelai.adaptive_run_store.MAX_ATTEMPTS", 1):
            attempt = self.journal.begin_model(lease, {}, now=101)
            self.journal.finish_model(lease, attempt, {}, now=102)
            with self.assertRaises(InputError):
                self.journal.begin_model(lease, {}, now=103)

    def test_reconciliation_audit_has_a_hard_limit(self):
        self.create()
        first = self.claim(lease_seconds=1, now=100)
        self.journal.begin_model(first, {}, now=100)
        self.journal.reconcile(FINGERPRINT, "first", True, now=101)
        second = self.claim(lease_seconds=1, now=101)
        self.journal.begin_model(second, {}, now=101)
        with patch("sentinelai.adaptive_run_store.MAX_AUDIT_RECORDS", 1):
            with self.assertRaises(InputError):
                self.journal.reconcile(FINGERPRINT, "second", True, now=102)
        self.assertEqual(len(self.journal.read().audit), 1)

    def test_invalid_clock_or_duration_does_not_claim(self):
        original = self.create()
        for value in (-1, float("nan"), float("inf"), True, "100"):
            with self.assertRaises(InputError):
                self.claim(now=value)
        for value in (0, -1, 86_401, float("nan"), True, "300"):
            with self.assertRaises(InputError):
                self.claim(lease_seconds=value, now=100)
        self.assertEqual(self.journal.read(), original)

    def test_symlinks_hardlinks_and_public_files_are_rejected(self):
        target = self.scratch / "victim"
        target.write_bytes(b"do not change")
        self.path.symlink_to(target)
        with self.assertRaises(InputError):
            self.create()
        with self.assertRaises(InputError):
            self.journal.read()
        self.assertEqual(target.read_bytes(), b"do not change")
        self.path.unlink()
        self.create()
        hardlink = self.scratch / "hardlink"
        os.link(self.path, hardlink)
        with self.assertRaises(InputError):
            self.journal.read()
        hardlink.unlink()
        os.chmod(self.path, 0o644)
        with self.assertRaises(InputError):
            self.journal.read()

    def test_sidecar_symlink_and_replaced_database_are_rejected(self):
        self.create()
        target = self.scratch / "victim"
        target.write_bytes(b"unchanged")
        sidecar = Path(str(self.path) + "-journal")
        sidecar.symlink_to(target)
        with self.assertRaises(InputError):
            self.journal.read()
        self.assertEqual(target.read_bytes(), b"unchanged")
        sidecar.unlink()
        replacement = self.scratch / "replacement"
        RunJournal(replacement).create(FINGERPRINT, {"replacement": True}, "offline-test")
        replacement.replace(self.path)
        with self.assertRaises(InputError):
            self.journal.read()

    def test_schema_tampering_and_oversized_stored_payload_are_rejected(self):
        self.create()
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("CREATE TRIGGER extra AFTER UPDATE ON adaptive_run BEGIN SELECT 1; END")
        with self.assertRaises(InputError):
            self.journal.read()
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TRIGGER extra")
            connection.execute("UPDATE adaptive_run SET payload = ?", ("x" * (3 * MAX_STATE_BYTES),))
        with self.assertRaises(InputError):
            self.journal.read()

    def test_status_metadata_and_repr_omit_state_notes_and_lease_secret(self):
        self.create({"private": "sensitive-state-value"})
        lease = self.claim(lease_seconds=1, now=100)
        self.journal.begin_model(lease, {"private": "sensitive-state-value"}, now=100)
        snapshot = self.journal.reconcile(FINGERPRINT, "sensitive-note-value", True, now=101)
        metadata = json.dumps(snapshot.metadata())
        for secret in ("sensitive-state-value", "sensitive-note-value", lease.token):
            self.assertNotIn(secret, metadata)
            self.assertNotIn(secret, repr(snapshot))
            self.assertNotIn(secret, repr(lease))
        self.assertEqual(snapshot.metadata()["unknown_usage_attempts"], 1)

    def test_model_name_is_data_and_never_sql(self):
        name = "model'); DROP TABLE adaptive_run; --"
        original = self.create(model=name)
        self.assertEqual(self.journal.read().model_name, name)
        self.assertEqual(self.claim(now=100).snapshot.run_id, original.run_id)

    def test_journal_session_supports_engine_hooks_and_detaches_loaded_state(self):
        self.create()
        session = JournalSession(self.journal, self.claim())
        self.assertEqual(session.run_id, session.lease.snapshot.run_id)
        self.assertEqual(session.load_state(), {})
        self.assertIsNone(session.cached_result)
        attempt = session.before_model({"model_calls": 1})
        self.assertEqual(attempt, self.journal.read().pending_attempt_id)
        session.after_model({"pending_action": {"name": "read_evidence"}})
        state = session.load_state()
        state["pending_action"]["name"] = "mutated"
        self.assertEqual(session.load_state()["pending_action"]["name"], "read_evidence")
        session.save_state({"observations": ["read"]})
        session.finish({"observations": ["read"]}, {"reason": "complete"})
        self.assertEqual(session.cached_result, {"reason": "complete"})
        self.assertEqual(self.journal.read().status, "completed")

    def test_completed_model_error_without_usage_remains_unknown_through_cached_resume(self):
        from sentinelai.bedrock_model import ModelError

        self.create()
        session = JournalSession(self.journal, self.claim())
        model = SimpleNamespace(model_name="offline-test", chat=Mock(side_effect=ModelError("private-transport-details")))

        result = run_investigation(model, session)

        model.chat.assert_called_once()
        self.assertEqual(result.usage.model_dump(), {"model_calls": 1, "calls_with_usage": 0, "input_tokens": 0, "output_tokens": 0})
        saved = RunJournal(self.path).read(FINGERPRINT)
        self.assertEqual(saved.status, "completed")
        self.assertEqual(saved.attempts[0]["status"], "completed")
        self.assertEqual(saved.attempts[0]["usage_status"], "unknown")
        self.assertEqual(saved.metadata()["unknown_usage_attempts"], 1)
        self.assertEqual(saved.metadata()["uncertain_outcome_attempts"], 0)
        self.assertNotIn("private-transport-details", json.dumps(saved.state))
        cached_journal = RunJournal(self.path)
        cached_session = JournalSession(cached_journal, cached_journal.claim(FINGERPRINT))
        unused = SimpleNamespace(model_name="offline-test", chat=Mock(side_effect=AssertionError("Model call repeated")))

        cached_result = run_investigation(unused, cached_session)

        unused.chat.assert_not_called()
        self.assertEqual(cached_result, result)
        self.assertEqual(cached_journal.read(), saved)
        self.assertEqual(cached_journal.read().metadata()["unknown_usage_attempts"], 1)

    def test_real_session_records_reported_provider_usage_for_success_and_model_error(self):
        from sentinelai.bedrock_model import ModelError, TokenUsage

        usage = TokenUsage(input_tokens=7, output_tokens=2)
        response = {"usage": usage, "tool_calls": [{"function": {"name": "finish", "arguments": {
            "outcome": "insufficient_evidence", "event_ids": ["r001"], "artifact_ids": [], "guidance_ids": [],
        }}}]}
        for index, answer in enumerate((response, ModelError("private-error", usage=usage))):
            with self.subTest(error=isinstance(answer, ModelError)):
                journal = RunJournal(self.scratch / f"reported-{index}.sqlite3")
                journal.create(FINGERPRINT, {}, "offline-test")
                session = JournalSession(journal, journal.claim(FINGERPRINT))
                chat = Mock(side_effect=answer) if isinstance(answer, ModelError) else Mock(return_value=answer)

                result = run_investigation(SimpleNamespace(model_name="offline-test", chat=chat), session)

                chat.assert_called_once()
                self.assertEqual(result.usage.model_dump(), {"model_calls": 1, "calls_with_usage": 1, "input_tokens": 7, "output_tokens": 2})
                saved = RunJournal(journal.path).read(FINGERPRINT)
                self.assertEqual(saved.status, "completed")
                self.assertEqual(saved.attempts[0]["status"], "completed")
                self.assertEqual(saved.attempts[0]["usage_status"], "reported")
                self.assertEqual(saved.metadata()["unknown_usage_attempts"], 0)
                self.assertEqual(saved.metadata()["uncertain_outcome_attempts"], 0)

    def test_session_only_counts_new_valid_nonnegative_integer_usage_as_reported(self):
        cases = (
            (None, False), ({}, False), ({"input_tokens": 7}, False),
            ({"input_tokens": -1, "output_tokens": 2}, False),
            ({"input_tokens": True, "output_tokens": 2}, False),
            ({"input_tokens": 7, "output_tokens": 2.0}, False),
            ({"input_tokens": "7", "output_tokens": 2}, False),
            ({"input_tokens": 0, "output_tokens": 0}, True),
            ({"input_tokens": 7, "output_tokens": 2}, True),
        )
        for index, (usage, reported) in enumerate(cases):
            with self.subTest(usage=usage):
                journal = RunJournal(self.scratch / f"usage-{index}.sqlite3")
                journal.create(FINGERPRINT, {}, "offline-test")
                session = JournalSession(journal, journal.claim(FINGERPRINT))
                session.before_model({"model_calls": 1, "steps": []})
                session.after_model({"model_calls": 1, "steps": [{"name": "model_call", "usage": usage}]})
                saved = journal.read()
                self.assertEqual(saved.attempts[0]["status"], "completed")
                self.assertEqual(saved.attempts[0]["usage_status"], "reported" if reported else "unknown")
                self.assertEqual(saved.metadata()["unknown_usage_attempts"], 0 if reported else 1)
                self.assertEqual(saved.metadata()["uncertain_outcome_attempts"], 0)

        valid = {"model_calls": 1, "steps": [{"name": "model_call", "usage": {"input_tokens": 7, "output_tokens": 2}}]}
        self.create(valid)
        session = JournalSession(self.journal, self.claim())
        session.before_model(valid)
        session.after_model(valid)
        self.assertEqual(self.journal.read().attempts[0]["usage_status"], "unknown")

    def test_legacy_completed_usage_status_is_readable_but_never_counted_as_reported(self):
        self.create()
        lease = self.claim(now=100)
        attempt = self.journal.begin_model(lease, {"model_calls": 1}, now=101)
        self.journal.finish_model(lease, attempt, {"model_calls": 1}, now=102)
        self.journal.finish(lease, {"model_calls": 1}, {"model_calls": 1}, now=103)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            payload = json.loads(connection.execute("SELECT payload FROM adaptive_run WHERE id = 1").fetchone()[0])
            payload["attempts"][0]["usage_status"] = "recorded_in_state"
            connection.execute("UPDATE adaptive_run SET payload = ? WHERE id = 1", (json.dumps(payload),))

        saved = RunJournal(self.path).read(FINGERPRINT)

        self.assertEqual(saved.status, "completed")
        self.assertEqual(saved.attempts[0]["usage_status"], "recorded_in_state")
        self.assertEqual(saved.metadata()["unknown_usage_attempts"], 1)
        self.assertEqual(saved.metadata()["uncertain_outcome_attempts"], 0)


if __name__ == "__main__":
    unittest.main()
