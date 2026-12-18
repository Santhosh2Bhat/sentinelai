"""Offline reference controller for contract tests; this is not an LLM evaluation.

Only the observable JSON message and offered tools inform this deterministic policy.
It has no fixture, answer-key, filesystem, network, or credential access.
"""

import json
import re
from datetime import datetime
from itertools import combinations

from sentinelai.guidance import CHECKS_BY_PASSAGE


def _time(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("Timezone required")
    return timestamp


def _active(history, timestamp):
    if any(not isinstance(e["revision"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}", e["revision"])
           for e in history["entries"]):
        raise ValueError("Invalid deployment revision")
    eligible = [(_time(e["effective_from"]), e["revision"]) for e in history["entries"]
                if _time(e["effective_from"]) <= timestamp]
    return max(eligible)[1] if eligible else None


def _in_window(policy, timestamp):
    return (_time(policy["valid_from"]) <= timestamp and
            (policy["valid_until"] is None or timestamp < _time(policy["valid_until"])))


def _overlap(left, right):
    return ((left["valid_until"] is None or _time(right["valid_from"]) < _time(left["valid_until"])) and
            (right["valid_until"] is None or _time(left["valid_from"]) < _time(right["valid_until"])))


def _sources(observations, name):
    selected = [o for o in observations if o["status"] == "ok" and o["name"] == name]
    for observation in selected:
        data = observation["data"]
        source_id = data["record_id"] if name == "preloaded_event" else data["id"]
        if (not isinstance(source_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", source_id) or
                observation["refs"] != [source_id]):
            raise ValueError("A successful source must have its observed reference")
    return [o["data"] for o in selected]


def _guidance(observations, release):
    return [p["id"] for o in observations if o["name"] == "search_guidance" and o["status"] == "ok"
            for p in o["data"]["guidance"] if p["id"] in o["refs"] and p["release"] == release and
            "verify_inspection_mode" in CHECKS_BY_PASSAGE.get(p["id"], ())]


def _candidate(kind, catalog, observations, attempted, timestamp):
    histories = _sources(observations, "read_deployment_history")
    active = {_active(h, timestamp) for h in histories} - {None}
    later = [e["revision"] for h in histories for e in h["entries"]
             if _time(e["effective_from"]) > timestamp]
    available = [c for c in catalog if c["kind"] == kind and c["id"] not in attempted]
    return min(available, default=None, key=lambda c: (
        0 if c.get("revision") in active else 1 if c.get("revision") in later else 2, c["id"]))


def _attempted(catalog, observations, timestamp):
    # Unavailable responses omit the requested ID. Replay our deterministic ranking
    # over earlier observations to recover the attempt without retaining case state.
    attempted = set()
    for index, observation in enumerate(observations):
        kind = {"read_policy_snapshot": "policy_snapshot",
                "read_deployment_history": "deployment_history"}.get(observation["name"])
        if kind and observation["status"] == "unavailable":
            candidate = _candidate(kind, catalog, observations[:index], attempted, timestamp)
            if candidate:
                attempted.add(candidate["id"])
        elif kind:
            attempted.update(observation["refs"])
    return attempted


def _outcome(event, policies, histories):
    timestamp = _time(event["timestamp"])
    if event["inline_result"] not in {"alert_only", "block", "drop", "reject", "partial_block", "would_block", "would_drop", "would_reject", "unknown"}:
        raise ValueError("Unknown normalized result")
    for policy in policies:
        start, end = _time(policy["valid_from"]), policy["valid_until"]
        if (policy["inspection_mode"] not in {"detection", "prevention"} or
                policy["rule_action"] not in {"alert", "block", "drop", "reject"} or
                not isinstance(policy["revision"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}", policy["revision"]) or
                _time(policy["captured_at"]) < start or (end is not None and _time(end) <= start)):
            raise ValueError("Invalid policy projection")
    for history in histories:
        times = [_time(e["effective_from"]) for e in history["entries"]]
        if not 1 <= len(times) <= 256 or any(a >= b for a, b in zip(times, times[1:])):
            raise ValueError("Invalid deployment projection")
    applicable = [p for p in policies if _in_window(p, timestamp)]
    active = {_active(h, timestamp) for h in histories} - {None}
    times = {_time(e["effective_from"]) for h in histories for e in h["entries"]}
    if (len(active) > 1 or
            len({(p["revision"], p["inspection_mode"], p["rule_action"]) for p in applicable}) > 1 or
            any(_overlap(left, right) and
                (left["revision"], left["inspection_mode"], left["rule_action"]) !=
                (right["revision"], right["inspection_mode"], right["rule_action"])
                for left, right in combinations(policies, 2)) or
            (active and any(p["revision"] not in active for p in applicable)) or
            any(len({_active(h, t) for h in histories} - {None}) > 1 for t in times)):
        return "conflicting_evidence"
    valid = [p for p in applicable if histories and all(_active(h, timestamp) == p["revision"] for h in histories)]
    for policy in policies:
        start = _time(policy["valid_from"])
        if (start > timestamp and _time(policy["captured_at"]) > timestamp and
                any(_active(h, timestamp) is not None and _active(h, timestamp) != policy["revision"] and
                    _active(h, start) == policy["revision"] and
                    any(timestamp < _time(e["effective_from"]) <= start and e["revision"] == policy["revision"]
                        for e in h["entries"]) for h in histories) and valid):
            return "deployment_changed_after_event"
    for policy in valid:
        mode, action, inline = policy["inspection_mode"], policy["rule_action"], event["inline_result"]
        if mode == "detection" and action != "alert" and inline == "would_" + action:
            return "detection_mode_consistent"
        if ((mode == "prevention" and action != "alert" and inline in {"would_" + action, "alert_only"}) or
                ((mode == "detection" or action == "alert") and inline in {"block", "drop", "reject"})):
            return "event_policy_conflict"
    return "insufficient_evidence"


class ReferencePolicyModel:
    """Deterministic observable-only controller, never a substitute for AI evaluation."""

    model_name = "reference-controller-no-llm"

    def chat(self, messages, *, tools=None, output_schema=None):
        observations = []
        try:
            observable = json.loads(next(m["content"] for m in reversed(messages) if m["role"] == "user"))
            observations = observable["observations"]
            return self._decide(observable, tools or [])
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, StopIteration, RecursionError):
            events = [o for o in observations if isinstance(o, dict) and o.get("name") == "preloaded_event"] if isinstance(observations, list) else []
            return self._finish("insufficient_evidence", events)

    @staticmethod
    def _call(name, arguments):
        return {"tool_calls": [{"function": {"name": name, "arguments": arguments}}]}

    def _finish(self, outcome, observations, release=None):
        refs = {"event_ids": [], "artifact_ids": [], "guidance_ids": []}
        for observation in observations:
            if not isinstance(observation, dict) or observation.get("status") != "ok":
                continue
            name = observation.get("name")
            key = {"preloaded_event": "event_ids", "search_guidance": "guidance_ids",
                   "read_policy_snapshot": "artifact_ids", "read_deployment_history": "artifact_ids"}.get(name)
            if key is None:
                continue
            allowed = observation.get("refs", [])
            allowed = allowed if isinstance(allowed, (list, tuple)) else []
            if key == "guidance_ids":
                allowed = (_guidance([observation], release) if outcome not in
                           {"insufficient_evidence", "conflicting_evidence"} else [])
            if isinstance(allowed, (list, tuple)):
                refs[key].extend(r for r in allowed if isinstance(r, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", r))
        return self._call("finish", {"outcome": outcome, **{k: sorted(set(v))[:3 if k == "guidance_ids" else 8] for k, v in refs.items()}})

    def _decide(self, observable, tools):
        observations, catalog, release = observable["observations"], observable["catalog"], observable["release"]
        events = _sources(observations, "preloaded_event")
        if len(events) != 1 or events[0]["event_type"] != "intrusion":
            return self._finish("insufficient_evidence", observations, release)
        event, timestamp = events[0], _time(events[0]["timestamp"])
        histories, policies = _sources(observations, "read_deployment_history"), _sources(observations, "read_policy_snapshot")
        outcome = _outcome(event, policies, histories)
        guidance = _guidance(observations, release)
        offered = {t["function"]["name"] for t in tools}
        budget = observable["budget"]
        can_read = budget["reads_remaining"] > 0 and budget["model_calls_remaining"] > 1
        if outcome != "conflicting_evidence" and can_read:
            attempted = ({a["arguments"]["artifact_id"] for a in observable["attempted_reads"]
                          if a["name"] in {"read_policy_snapshot", "read_deployment_history"}}
                         if "attempted_reads" in observable else _attempted(catalog, observations, timestamp))
            history = _candidate("deployment_history", catalog, observations, attempted, timestamp)
            policy = _candidate("policy_snapshot", catalog, observations, attempted, timestamp)
            active = {_active(h, timestamp) for h in histories} - {None}
            current = policy is not None and policy.get("revision") in active
            later = policy is not None and any(e["revision"] == policy.get("revision") and
                    _time(e["effective_from"]) > timestamp for h in histories for e in h["entries"])
            # First find the event-time revision, then inspect additional histories
            # and overlapping exports before resolving an interpretation.
            if history and (not histories or not current):
                action = ("read_deployment_history", {"artifact_id": history["id"]})
            elif policy and (current or outcome == "insufficient_evidence" or
                             (later and budget["reads_remaining"] >= (1 if guidance else 2) and
                              budget["model_calls_remaining"] >= (2 if guidance else 3))):
                action = ("read_policy_snapshot", {"artifact_id": policy["id"]})
            elif history:
                action = ("read_deployment_history", {"artifact_id": history["id"]})
            elif outcome != "insufficient_evidence" and not guidance and not any(o["name"] == "search_guidance" for o in observations):
                action = ("search_guidance", {"query": "Snort inspection mode rule action Would Block"})
            else:
                action = None
            if action and action[0] in offered:
                return self._call(*action)
        if outcome not in {"insufficient_evidence", "conflicting_evidence"} and not guidance:
            outcome = "insufficient_evidence"
        return self._finish(outcome, observations, release)
