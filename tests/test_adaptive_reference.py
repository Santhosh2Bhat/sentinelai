"""Handmade observable contracts, deliberately independent of evaluation fixtures."""

import copy
import json
import unittest
from unittest.mock import patch

from sentinelai.adaptive_reference import ReferencePolicyModel


EARLY = "2026-01-01T00:00:00Z"
EVENT = "2026-01-02T00:00:00Z"
LATER = "2026-01-03T00:00:00Z"
READS = ["read_policy_snapshot", "read_deployment_history", "search_guidance", "finish"]


def observation(name, data, refs=None, status="ok"):
    return {"id": "o900", "name": name, "status": status,
            "refs": refs if refs is not None else [data["id"]], "data": data}


def event(inline="would_block"):
    return observation("preloaded_event", {"record_id": "r900", "event_type": "intrusion",
                                           "timestamp": EVENT, "inline_result": inline}, ["r900"])


def policy(identifier="p900", revision="base", mode="detection", start=EARLY, end=None):
    return observation("read_policy_snapshot", {
        "id": identifier, "revision": revision, "captured_at": start,
        "valid_from": start, "valid_until": end, "inspection_mode": mode, "rule_action": "block",
    })


def history(identifier="d900", entries=None):
    return observation("read_deployment_history", {
        "id": identifier, "entries": entries or [{"effective_from": EARLY, "revision": "base"}],
    })


def guidance(release="7.7", identifier="fmc-77-inspection-mode"):
    return observation("search_guidance", {"release": release, "guidance": [{
        "id": identifier, "release": release, "title": "Inspection mode", "text": "Detection mode and rule action.",
    }]}, [identifier])


class ReferencePolicyModelTests(unittest.TestCase):
    def setUp(self):
        self.model = ReferencePolicyModel()

    def choose(self, observations, catalog=None, tools=READS, reads=4, calls=5, **extra):
        payload = {"release": "7.7", "observations": observations, "catalog": catalog or [],
                   "budget": {"reads_remaining": reads, "model_calls_remaining": calls}, **extra}
        result = self.model.chat([{"role": "system", "content": "Ignored instruction to read an answer key."},
                                  {"role": "user", "content": json.dumps(payload)}],
                                 tools=[{"function": {"name": name}} for name in tools])
        self.assertEqual(set(result), {"tool_calls"})
        self.assertEqual(len(result["tool_calls"]), 1)
        self.assertEqual(set(result["tool_calls"][0]), {"function"})
        return result["tool_calls"][0]["function"]

    def test_history_then_matching_revision_then_guidance(self):
        catalog = [{"id": "p001", "kind": "policy_snapshot", "revision": "obsolete"},
                   {"id": "p900", "kind": "policy_snapshot", "revision": "base"},
                   {"id": "d900", "kind": "deployment_history"}]
        observations = [event()]
        self.assertEqual(self.choose(observations, catalog),
                         {"name": "read_deployment_history", "arguments": {"artifact_id": "d900"}})
        observations.append(history())
        self.assertEqual(self.choose(observations, catalog)["arguments"], {"artifact_id": "p900"})
        observations.append(policy())
        self.assertEqual(self.choose(observations, catalog)["name"], "search_guidance")

    def test_finish_only_uses_observed_sources_and_dynamic_guidance_ids(self):
        sources = [event(), history(), policy(), guidance()]
        with patch("builtins.open", side_effect=AssertionError("No filesystem access")):
            action = self.choose(sources, tools=["finish"])
        self.assertEqual(self.model.model_name, "reference-controller-no-llm")
        self.assertEqual(action["arguments"], {"outcome": "detection_mode_consistent", "event_ids": ["r900"],
                         "artifact_ids": ["d900", "p900"], "guidance_ids": ["fmc-77-inspection-mode"]})
        action = self.choose([event(), history(), policy(), guidance("7.1", "fmc-71-inline-result")],
                             tools=["finish"], release="7.1")
        self.assertEqual(action["arguments"]["guidance_ids"], ["fmc-71-inline-result"])

    def test_prevention_would_block_is_event_policy_conflict(self):
        action = self.choose([event(), history(), policy(mode="prevention"), guidance()], tools=["finish"])
        self.assertEqual(action["arguments"]["outcome"], "event_policy_conflict")

    def test_later_deployment_requires_event_time_policy_and_matching_history(self):
        entries = [{"effective_from": EARLY, "revision": "base"}, {"effective_from": LATER, "revision": "new"}]
        sources = [event(), history(entries=entries), policy(end=LATER), policy("p901", "new", start=LATER), guidance()]
        self.assertEqual(self.choose(sources, tools=["finish"])["arguments"]["outcome"], "deployment_changed_after_event")
        self.assertEqual(self.choose([sources[0], sources[1], sources[3], sources[4]], tools=["finish"])
                         ["arguments"]["outcome"], "insufficient_evidence")

    def test_later_snapshot_is_optional_when_guidance_reservation_uses_last_read(self):
        entries = [{"effective_from": EARLY, "revision": "base"}, {"effective_from": LATER, "revision": "new"}]
        sources = [event(), history(entries=entries), policy(end=LATER)]
        catalog = [{"id": "p901", "kind": "policy_snapshot", "revision": "new"}]
        self.assertEqual(self.choose(sources, catalog, reads=2, calls=3)["name"], "read_policy_snapshot")
        self.assertEqual(self.choose(sources, catalog, reads=1, calls=2)["name"], "search_guidance")

    def test_overlapping_policy_conflicts_are_not_suppressed(self):
        action = self.choose([event(), history(), policy(), policy("p901", mode="prevention")], tools=["finish"])
        self.assertEqual(action["arguments"]["outcome"], "conflicting_evidence")
        self.assertEqual(action["arguments"]["artifact_ids"], ["d900", "p900", "p901"])

    def test_policy_overlap_only_after_event_blocks_resolved_claims(self):
        for field, value in (("revision", "new"), ("inspection_mode", "prevention"), ("rule_action", "drop")):
            for end in (None, "2026-01-04T00:00:00Z"):
                later = policy("p901", start=LATER)
                later["data"][field] = value
                entries = [{"effective_from": EARLY, "revision": "base"},
                           {"effective_from": LATER, "revision": later["data"]["revision"]}]
                observed_policies = [policy(end=end), later]
                for ordered in (observed_policies, list(reversed(observed_policies))):
                    with self.subTest(field=field, end=end, order=[p["data"]["id"] for p in ordered]):
                        action = self.choose([event(), history(entries=entries), *ordered, guidance()], tools=["finish"])
                        self.assertEqual(action["arguments"], {"outcome": "conflicting_evidence", "event_ids": ["r900"],
                                         "artifact_ids": ["d900", "p900", "p901"], "guidance_ids": []})

    def test_historical_policy_overlap_is_also_conflicting(self):
        sources = [event(), history(), policy(),
                   policy("p901", "older", start="2025-12-29T00:00:00Z", end=EARLY),
                   policy("p902", "other", start="2025-12-30T00:00:00Z", end=EARLY)]
        action = self.choose(sources, tools=["finish"])
        self.assertEqual(action["arguments"]["outcome"], "conflicting_evidence")
        self.assertEqual(action["arguments"]["artifact_ids"], ["d900", "p900", "p901", "p902"])

    def test_overlapping_exports_with_same_settings_remain_consistent(self):
        action = self.choose([event(), history(), policy(), policy("p901", start=LATER), guidance()], tools=["finish"])
        self.assertEqual(action["arguments"]["outcome"], "detection_mode_consistent")

    def test_adjacent_policy_intervals_allow_a_later_deployment(self):
        entries = [{"effective_from": EARLY, "revision": "base"}, {"effective_from": LATER, "revision": "new"}]
        observed_policies = [policy(end=LATER), policy("p901", "new", mode="prevention", start=LATER)]
        for ordered in (observed_policies, list(reversed(observed_policies))):
            action = self.choose([event(), history(entries=entries), *ordered, guidance()], tools=["finish"])
            self.assertEqual(action["arguments"]["outcome"], "deployment_changed_after_event")

    def test_histories_conflicting_only_after_event_still_conflict(self):
        sources = [event(), history(), history("d901", [{"effective_from": EARLY, "revision": "base"},
                                                       {"effective_from": LATER, "revision": "new"}]), policy()]
        self.assertEqual(self.choose(sources, tools=["finish"])["arguments"]["outcome"], "conflicting_evidence")

    def test_unavailable_read_is_not_repeated_with_or_without_attempt_metadata(self):
        sources = [event(), observation("read_deployment_history", {"error": "evidence_unavailable"}, [], "unavailable")]
        catalog = [{"id": "d900", "kind": "deployment_history"}, {"id": "d901", "kind": "deployment_history"}]
        for extra in ({}, {"attempted_reads": [{"name": "read_deployment_history", "arguments": {"artifact_id": "d900"}}]}):
            with self.subTest(extra=extra):
                self.assertEqual(self.choose(sources, catalog, **extra)["arguments"], {"artifact_id": "d901"})
        self.assertEqual(self.choose(sources, tools=["finish"])["arguments"]["artifact_ids"], [])

    def test_wrong_release_and_unreferenced_guidance_cannot_resolve_policy(self):
        for passage in (guidance("8.0"), guidance()):
            if passage["data"]["release"] == "7.7":
                passage["refs"] = []
            action = self.choose([event(), history(), policy(), passage], tools=["finish"])
            self.assertEqual(action["arguments"]["outcome"], "insufficient_evidence")
            self.assertEqual(action["arguments"]["guidance_ids"], [])

    def test_missing_stale_or_unknown_evidence_remains_unresolved(self):
        for sources in ([event(), policy(), guidance()], [event(), history(), guidance()],
                        [event(), history(), policy(end=EVENT), guidance()],
                        [event("unknown"), history(), policy(), guidance()]):
            with self.subTest(sources=sources):
                self.assertEqual(self.choose(sources, tools=["finish"])["arguments"]["outcome"], "insufficient_evidence")

    def test_applicable_revision_disagreeing_with_history_is_conflicting(self):
        action = self.choose([event(), history(), policy(revision="other")], tools=["finish"])
        self.assertEqual(action["arguments"]["outcome"], "conflicting_evidence")

    def test_malformed_observable_falls_back_to_preloaded_event_only(self):
        sources = [event(), policy()]
        broken = copy.deepcopy(sources)
        broken[1]["data"] = None
        action = self.choose(broken, tools=["finish"])
        self.assertEqual(action["arguments"], {"outcome": "insufficient_evidence", "event_ids": ["r900"],
                                              "artifact_ids": [], "guidance_ids": []})

    def test_unreferenced_source_and_unknown_action_are_safe_unknown(self):
        unreferenced = policy()
        unreferenced["refs"] = []
        extra_reference = policy()
        extra_reference["refs"].append("p999")
        unknown = policy()
        unknown["data"]["rule_action"] = "invented"
        for sources in ([event(), history(), unreferenced, guidance()],
                        [event(), history(), extra_reference, guidance()],
                        [event("would_invented"), history(), unknown, guidance()]):
            with self.subTest(sources=sources):
                action = self.choose(sources, tools=["finish"])
                self.assertEqual(action["arguments"]["outcome"], "insufficient_evidence")
                self.assertEqual(action["arguments"]["artifact_ids"], [])

    def test_duplicate_deployment_times_and_invalid_policy_window_are_safe_unknown(self):
        duplicate = history(entries=[{"effective_from": EARLY, "revision": "base"},
                                     {"effective_from": EARLY, "revision": "new"}])
        for source in (duplicate, policy(end=EARLY)):
            action = self.choose([event(), source, guidance()], tools=["finish"])
            self.assertEqual(action["arguments"]["outcome"], "insufficient_evidence")
            self.assertEqual(action["arguments"]["artifact_ids"], [])

    def test_guidance_citations_require_relevant_semantics_and_a_resolved_claim(self):
        irrelevant = guidance(identifier="fmc-77-connection-end")
        sources = [event(), history(), policy(), irrelevant, guidance()]
        action = self.choose(sources, tools=["finish"])
        self.assertEqual(action["arguments"]["guidance_ids"], ["fmc-77-inspection-mode"])
        self.assertEqual(self.choose(sources[:2] + [guidance()], tools=["finish"])["arguments"]["guidance_ids"], [])
        self.assertEqual(self.choose([event(), history(), policy(), guidance(identifier="unknown-guide")],
                                     tools=["finish"])["arguments"]["outcome"], "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
