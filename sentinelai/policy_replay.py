"""Validate the bundled public recordings without loading cloud dependencies."""

import re
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sentinelai.cases import FIXTURE_DIR
from sentinelai.guidance import GuidanceCorpus
from sentinelai.policy_context import DeploymentHistory, PolicySnapshot
from sentinelai.records import FtdEvent, InputError, decode_json
from sentinelai.triage import SnortResult


WEB_DIR = Path(__file__).parent / "web"
REPLAY_ASSETS = ("assets/investigation.css", "assets/investigation.js")
_OUTCOMES = {
    "detection_mode_consistent", "event_policy_conflict", "deployment_changed_after_event",
    "insufficient_evidence", "conflicting_evidence",
}
_FORBIDDEN = {"device_uuid", "source_label", "signature", "source_ip", "destination_ip", "password",
              "aws_access_key_id", "aws_secret_access_key", "authorization"}
_DATA_KEYS = {
    "preloaded_event": {"record_id", "event_type", "timestamp", "inline_result"},
    "read_policy_snapshot": {"id", "revision", "captured_at", "valid_from", "valid_until", "inspection_mode", "rule_action"},
    "read_deployment_history": {"id", "entries"},
    "search_guidance": {"release", "guidance"},
}


def _check_data(value: Any, depth: int = 0) -> None:
    if depth > 12:
        raise ValueError("Replay data is too deeply nested")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or key.casefold() in _FORBIDDEN:
                raise ValueError("Replay data contains a private field")
            if key == "source_url":
                parsed = urlsplit(child) if isinstance(child, str) else None
                if parsed is None or parsed.scheme != "https" or parsed.netloc not in {"www.cisco.com", "cisco.com"}:
                    raise ValueError("Replay guidance needs an approved public source")
            _check_data(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 256:
            raise ValueError("Replay data contains too many entries")
        for child in value:
            _check_data(child, depth + 1)
    elif isinstance(value, str):
        if len(value) > 8000 or re.search(r"(?:AKIA|ASIA)[A-Z0-9]{16}|/Users/|/private/tmp/", value):
            raise ValueError("Replay data contains a private path, credential pattern, or oversized field")


def _references(refs: Any, limit: int = 8) -> None:
    if not isinstance(refs, list) or len(refs) > limit or any(
        not isinstance(ref, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", ref) is None
        for ref in refs
    ):
        raise ValueError("Replay references must be bounded identifiers")


def _request(request: Any) -> None:
    if not isinstance(request, dict) or set(request) != {"name", "arguments"} or not isinstance(request["arguments"], dict):
        raise ValueError("Replay requests must use a bounded tool envelope")
    name, arguments = request["name"], request["arguments"]
    if name in {"read_policy_snapshot", "read_deployment_history"}:
        if set(arguments) != {"artifact_id"}:
            raise ValueError("Artifact requests must contain only an identifier")
        _references([arguments["artifact_id"]], 1)
    elif name == "search_guidance":
        if set(arguments) != {"query"} or not isinstance(arguments["query"], str) or not 1 <= len(arguments["query"]) <= 512:
            raise ValueError("Guidance requests must contain only a bounded query")
    elif name == "finish":
        if set(arguments) != {"outcome", "event_ids", "artifact_ids", "guidance_ids"}:
            raise ValueError("Finish requests must contain only outcome and references")
        if not isinstance(arguments["outcome"], str) or arguments["outcome"] not in _OUTCOMES:
            raise ValueError("Finish requests have an unsupported outcome")
        for field in ("event_ids", "artifact_ids", "guidance_ids"):
            _references(arguments[field], 3 if field == "guidance_ids" else 8)
    else:
        raise ValueError("Replay request uses an unsupported tool")


def _check_result(result: dict[str, Any]) -> None:
    fields = {"schema_version", "mode", "outcome", "next_check", "event_ids", "artifact_ids", "guidance_ids",
              "observations", "steps", "usage", "model", "run_id", "reason"}
    if set(result) != fields or result["schema_version"] != "1":
        raise ValueError("Replay results must use the published result fields")
    for key in ("mode", "outcome", "next_check", "model", "run_id", "reason"):
        if not isinstance(result[key], str) or not 1 <= len(result[key]) <= 1000:
            raise ValueError("Replay result metadata must be bounded text")
    for key in ("event_ids", "artifact_ids", "guidance_ids"):
        _references(result[key], 3 if key == "guidance_ids" else 8)
    if result["outcome"] not in _OUTCOMES or result["mode"] not in {"adaptive", "fixed", "fallback"}:
        raise ValueError("Replay result has an unsupported outcome")
    observations, steps = result["observations"], result["steps"]
    if not isinstance(observations, list) or len(observations) > 5 or not isinstance(steps, list) or len(steps) > 14:
        raise ValueError("Replay trace exceeds its bounds")
    for observation in observations:
        if set(observation) != {"id", "name", "status", "refs", "data"}:
            raise ValueError("Replay observations have unsupported fields")
        name, status, data = observation["name"], observation["status"], observation["data"]
        if name not in _DATA_KEYS or status not in {"ok", "unavailable"} or not isinstance(data, dict):
            raise ValueError("Replay observation is invalid")
        allowed = {"error"} if status == "unavailable" else _DATA_KEYS[name]
        if set(data) != allowed:
            raise ValueError("Replay observation contains unsupported data")
        _references(observation["refs"])
        if status == "unavailable":
            if data != {"error": "evidence_unavailable"}:
                raise ValueError("Replay failure messages must be uniform")
        elif name == "read_policy_snapshot":
            PolicySnapshot.model_validate({**data, "device_uuid": "redacted", "sid": 0, "source_label": "Public replay"})
        elif name == "read_deployment_history":
            DeploymentHistory.model_validate({**data, "device_uuid": "redacted", "source_label": "Public replay"})
        elif name == "search_guidance":
            GuidanceCorpus.model_validate({"version": "public-replay", "passages": data["guidance"]})
        else:
            _references([data["record_id"]], 1)
            if data["inline_result"] not in set(SnortResult):
                raise ValueError("Replay event must use a normalized Inline Result")
            FtdEvent.model_validate({key: value for key, value in data.items() if key != "record_id"})
        _check_data(data)
    usage = result["usage"]
    if not isinstance(usage, dict) or set(usage) != {"model_calls", "calls_with_usage", "input_tokens", "output_tokens"}:
        raise ValueError("Replay usage is invalid")
    if any(type(count) is not int or count < 0 for count in usage.values()):
        raise ValueError("Replay usage must contain nonnegative integer counts")
    if usage["model_calls"] > 5 or usage["calls_with_usage"] > usage["model_calls"]:
        raise ValueError("Replay model-call counts exceed the budget")
    for step in steps:
        if not isinstance(step, dict) or not set(step).issubset({"name", "status", "elapsed_ms", "usage", "request", "proposed_read_count"}):
            raise ValueError("Replay steps have unsupported fields")
        if not {"name", "status", "elapsed_ms"}.issubset(step):
            raise ValueError("Replay steps are incomplete")
        if step["status"] not in {"ok", "failed"} or type(step["elapsed_ms"]) is not int or step["elapsed_ms"] < 0:
            raise ValueError("Replay step timing or status is invalid")
        if not isinstance(step["name"], str) or step["name"] not in {
            "model_call", "read_policy_snapshot", "read_deployment_history", "search_guidance", "finish",
        }:
            raise ValueError("Replay step uses an unsupported operation")
        if "request" in step:
            _request(step["request"])
        if "proposed_read_count" in step and (
            step["name"] != "model_call" or step["status"] != "ok"
            or type(step["proposed_read_count"]) is not int or not 2 <= step["proposed_read_count"] <= 4
        ):
            raise ValueError("Replay proposed-read counts must identify a validated model read batch")
        if "usage" in step:
            if not isinstance(step["usage"], dict) or set(step["usage"]) != {"input_tokens", "output_tokens"} or any(
                type(value) is not int or value < 0 for value in step["usage"].values()
            ):
                raise ValueError("Replay step usage has unsupported fields")
    _check_data(result)


class ReplayCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,79}$")]
    title: Annotated[str, Field(min_length=1, max_length=120)]
    question: Annotated[str, Field(min_length=1, max_length=400)]
    result: dict[str, Any]
    fixed: dict[str, Any] | None = None

    @model_validator(mode="after")
    def public_results(self):
        try:
            _check_result(self.result)
            if self.fixed is not None:
                _check_result(self.fixed)
        except (TypeError, KeyError, AttributeError):
            raise ValueError("Replay fields must match the public trace contract") from None
        return self


class ReplaySet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1"]
    provenance: Literal["synthetic"]
    recording_kind: Literal["bedrock", "scripted", "pending"]
    recorded_at_utc: str | None
    source_commit: Annotated[str, Field(pattern=r"^(?:[0-9a-f]{40}|working-tree|pending)$")]
    cases: Annotated[tuple[ReplayCase, ...], Field(max_length=10)]

    @model_validator(mode="after")
    def recording_metadata(self):
        if self.recording_kind == "pending":
            if self.cases or self.recorded_at_utc is not None or self.source_commit != "pending":
                raise ValueError("A pending recording cannot contain completed cases")
        elif not self.cases or not self.recorded_at_utc or self.source_commit == "pending":
            raise ValueError("A completed recording requires cases, time, and source revision")
        _check_data(self.model_dump(mode="json"))
        return self


def load_replays() -> ReplaySet:
    raw = (FIXTURE_DIR / "adaptive-replays.json").read_bytes()
    if len(raw) > 2 * 1024 * 1024:
        raise InputError("The bundled replay exceeds its public size limit")
    try:
        return ReplaySet.model_validate(decode_json(raw.decode("utf-8")))
    except (ValueError, ValidationError, RecursionError):
        raise InputError("The bundled investigation replay is invalid") from None


def public_replay_html(csp: str) -> str:
    html = (WEB_DIR / "investigation.html").read_text(encoding="utf-8")
    marker = '  <meta charset="utf-8">'
    if html.count(marker) != 1:
        raise InputError("The replay page needs its charset build marker")
    html = html.replace(marker, f'{marker}\n  <meta http-equiv="Content-Security-Policy" content="{csp}">', 1)
    for asset in REPLAY_ASSETS:
        original = f'"/{asset}"'
        if html.count(original) != 1:
            raise InputError("The replay page needs each approved asset exactly once")
        html = html.replace(original, f'"./{asset}"', 1)
    return html
