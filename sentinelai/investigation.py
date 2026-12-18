import json
from collections.abc import Callable
from hashlib import sha256
from operator import add
from time import perf_counter
from typing import Annotated, Any, Literal, Protocol
from uuid import UUID, uuid4

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from typing_extensions import TypedDict

from sentinelai.bedrock_model import ModelError, TokenUsage
from sentinelai.case_evidence import CaseEvidenceLookup, EvidenceArguments
from sentinelai.checklist import CaseCheckID, CaseResult, RunWindow
from sentinelai.guidance import (
    CHECK_TEXT, CHECKS_BY_PASSAGE, RELEASE_PATTERN, Check, GuidanceCorpus, GuidancePassage, search_guidance,
)
from sentinelai.policy import PolicyStatus
from sentinelai.records import Evidence, InputError, decode_json
from sentinelai.triage import (
    CONNECTION_ACTIONS, INLINE_RESULTS, TRIAGE_CHECK_TEXT, SnortResult, connection_key, normalize_label,
)


_HANDOFF_CHECK_TEXT = {**TRIAGE_CHECK_TEXT, **CHECK_TEXT}
_ASSISTED_CHECK_BY_TEXT = {text: check_id for check_id, text in _HANDOFF_CHECK_TEXT.items()}


class InvestigationModel(Protocol):
    model_name: str

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


class SearchArguments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: Annotated[str, Field(strict=True, min_length=1, max_length=512)]


LookupTool = Literal["search_guidance", "read_evidence"]


class ToolFunction(BaseModel):
    name: LookupTool
    arguments: dict[str, Any]


class ToolCall(BaseModel):
    function: ToolFunction


class HandoffDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check: Check | CaseCheckID
    evidence_ids: Annotated[tuple[str, ...], Field(min_length=1, max_length=3)]
    guidance_ids: Annotated[tuple[str, ...], Field(max_length=3)]


StepName = Literal["select_tool", "search_guidance", "read_evidence", "draft_handoff"]
InvestigationMode = Literal["assisted", "rules_fallback", "paused"]


class InvestigationStep(BaseModel):
    # Keep step data suitable for the diagnostic trace.
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: StepName
    status: Literal["ok", "failed"]
    elapsed_ms: Annotated[int, Field(strict=True, ge=0)]
    usage: TokenUsage | None = Field(default=None, exclude_if=lambda value: value is None)


class InvestigationCheckpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1"] = "1"
    trace_id: UUID
    context_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    tool: LookupTool
    lookup_ids: Annotated[tuple[Annotated[str, Field(min_length=1, max_length=80)], ...],
                          Field(min_length=1, max_length=3)]
    steps: tuple[InvestigationStep, InvestigationStep]

    @model_validator(mode="after")
    def validate_lookup(self) -> "InvestigationCheckpoint":
        if [(step.name, step.status) for step in self.steps] != [("select_tool", "ok"), (self.tool, "ok")]:
            raise ValueError("Checkpoint must contain a successful model selection and lookup")
        if len(set(self.lookup_ids)) != len(self.lookup_ids) or (self.tool == "read_evidence" and len(self.lookup_ids) != 1):
            raise ValueError("Checkpoint must identify the completed lookup")
        return self


class InvestigationUsage(BaseModel):
    model_calls: int
    calls_with_usage: int
    input_tokens: int
    output_tokens: int


class InvestigationTrace(BaseModel):
    schema_version: Literal["1"] = "1"
    trace_id: UUID
    model: str
    mode: InvestigationMode
    reason: str
    usage: InvestigationUsage
    steps: tuple[InvestigationStep, ...]


class InvestigationResult(BaseModel):
    case: CaseResult
    release: str
    corpus_version: str
    model: str
    mode: InvestigationMode
    reason: str
    next_check: str
    evidence_ids: tuple[str, ...] = ()
    guidance: tuple[GuidancePassage, ...] = ()
    steps: tuple[InvestigationStep, ...] = ()
    trace_id: UUID = Field(default_factory=uuid4)
    checkpoint: InvestigationCheckpoint | None = Field(default=None, exclude=True)

    @property
    def next_check_id(self) -> CaseCheckID | Check | None:
        if self.mode == "assisted":
            return _ASSISTED_CHECK_BY_TEXT.get(self.next_check)
        return self.case.next_check_id

    @property
    def usage(self) -> InvestigationUsage:
        calls = [step for step in self.steps if step.name in ("select_tool", "draft_handoff")]
        reported = [step.usage for step in calls if step.usage is not None]
        return InvestigationUsage(
            model_calls=len(calls), calls_with_usage=len(reported),
            input_tokens=sum(usage.input_tokens for usage in reported),
            output_tokens=sum(usage.output_tokens for usage in reported),
        )

    def trace(self) -> InvestigationTrace:
        return InvestigationTrace(
            trace_id=self.trace_id, model=self.model, mode=self.mode, reason=self.reason,
            usage=self.usage, steps=self.steps,
        )


class InvestigationState(TypedDict, total=False):
    tool: ToolFunction
    tool_result: dict[str, Any]
    passages: tuple[GuidancePassage, ...]
    handoff: HandoffDraft
    reason: str
    steps: Annotated[tuple[InvestigationStep, ...], add]


TOOLS = [
    {"type": "function", "function": {
        "name": "search_guidance",
        "description": (
            "Search the Cisco documentation for this FMC release. "
            "Use specific firewall terms from the observed comparisons as keywords."
        ),
        "parameters": SearchArguments.model_json_schema(),
    }},
    {"type": "function", "function": {
        "name": "read_evidence",
        "description": "Inspect the event type and verified comparisons tied to one cited record in this case.",
        "parameters": EvidenceArguments.model_json_schema(),
    }},
]


def step(
    name: StepName, started: float, status: Literal["ok", "failed"] = "ok", *, usage: object = None,
) -> tuple[InvestigationStep, ...]:
    return (InvestigationStep(
        name=name, status=status, elapsed_ms=round((perf_counter() - started) * 1000),
        usage=usage if isinstance(usage, TokenUsage) else None,
    ),)


def checkpoint_fingerprint(
    case: CaseResult, records: tuple[Evidence, ...], corpus: GuidanceCorpus, release: str,
    model_name: str, checklist_sha256: str, window: RunWindow,
) -> str:
    context = {
        "workflow_version": "2",
        "case": case.model_dump(mode="json"),
        "records": [(item.id, item.location, item.record.model_dump(mode="json", exclude_unset=True))
                    for item in records],
        "corpus": corpus.model_dump(mode="json"),
        "release": release,
        "model": model_name,
        "checklist_sha256": checklist_sha256,
        "window": window.model_dump(mode="json"),
    }
    return sha256(json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def restore_lookup(
    checkpoint: InvestigationCheckpoint, evidence: CaseEvidenceLookup, corpus: GuidanceCorpus, release: str,
) -> InvestigationState:
    if checkpoint.tool == "read_evidence":
        record = evidence.read(checkpoint.lookup_ids[0])
        return {"tool_result": record.model_dump(mode="json"), "steps": checkpoint.steps}

    eligible = {passage.id: passage for passage in corpus.passages
                if passage.release == release and passage.id in CHECKS_BY_PASSAGE}
    if not set(checkpoint.lookup_ids).issubset(eligible):
        raise InputError("Checkpoint guidance does not belong to the selected release")
    passages = tuple(eligible[passage_id] for passage_id in checkpoint.lookup_ids)
    return {
        "tool_result": {"guidance": [passage.model_dump(mode="json") for passage in passages]},
        "passages": passages,
        "steps": checkpoint.steps,
    }


def local_check_support(
    case: CaseResult, records: tuple[Evidence, ...], evidence: CaseEvidenceLookup,
) -> tuple[CaseCheckID | Check, tuple[str, ...]]:
    """Restrict a rules-selected collection check to the cited facts that support it."""
    available_ids = set(evidence.evidence_ids)
    scoped = tuple(item for item in records if item.id in available_ids)
    intrusions = tuple(item for item in scoped if item.record.event_type == "intrusion")
    check = case.next_check_id
    support: tuple[str, ...] = ()
    if case.reason == "checked" and len(intrusions) == 1:
        intrusion = intrusions[0]
        identity = connection_key(intrusion.record)
        if check == "get_connection_identity" and identity is None:
            support = (intrusion.id,)
        elif check == "look_for_connection_end" and identity is not None:
            related = tuple(item for item in scoped if connection_key(item.record) == identity)
            if not any(item.record.event_type == "connection_end" for item in related):
                support = tuple(item.id for item in related
                                if item.record.event_type in {"intrusion", "connection_start"})
        elif check == "review_connection_end_action" and identity is not None:
            support = tuple(
                item.id for item in scoped
                if item.record.event_type == "connection_end" and connection_key(item.record) == identity
                and normalize_label(item.record.action) not in CONNECTION_ACTIONS
            )
        elif check == "review_inline_result" and (
            INLINE_RESULTS.get(normalize_label(intrusion.record.inline_result), SnortResult.UNKNOWN)
            == SnortResult.UNKNOWN
        ):
            support = (intrusion.id,)
    return (check, support) if support else ("review_cited_records", evidence.evidence_ids)


def run_investigation(
    case: CaseResult,
    records: tuple[Evidence, ...],
    corpus: GuidanceCorpus,
    release: str,
    model: InvestigationModel,
    *,
    fixed_lookup: bool = False,
    checkpoint_context: str | None = None,
    resume_from: InvestigationCheckpoint | None = None,
    claim_resume: Callable[[], None] | None = None,
) -> InvestigationResult:
    if not RELEASE_PATTERN.fullmatch(release):
        raise InputError("Specify the FMC release as major.minor, such as 7.7")

    if fixed_lookup and (checkpoint_context is not None or resume_from is not None or claim_resume is not None):
        raise InputError("Run the fixed lookup comparison as a fresh investigation")

    if resume_from is not None and checkpoint_context != resume_from.context_sha256:
        raise InputError("The checkpoint does not match this investigation's inputs")
    trace_id = resume_from.trace_id if resume_from is not None else uuid4()
    shared = {"case": case, "release": release, "corpus_version": corpus.version, "model": model.model_name,
              "trace_id": trace_id}
    evidence = CaseEvidenceLookup(case, records)
    evidence_ids = evidence.evidence_ids
    if case.status == PolicyStatus.PASS or not evidence_ids:
        if resume_from is not None:
            raise InputError("The checkpoint requires a case with cited evidence and a follow-up check")
        reason = "not_required" if case.status == PolicyStatus.PASS else "no_case_evidence"
        return InvestigationResult(**shared, mode="rules_fallback", reason=reason, next_check=case.next_check)
    if case.reason == "multiple_intrusions" or case.next_check_id == "compare_end_actions":
        if resume_from is not None:
            raise InputError("The checkpoint requires a case without ambiguous evidence")
        return InvestigationResult(
            **shared, mode="rules_fallback", reason="ambiguous_case_evidence", next_check=case.next_check,
        )

    local_check, local_evidence_ids = local_check_support(case, records, evidence)
    mismatch = next((item for item in evidence.comparisons if item.status == PolicyStatus.MISMATCH), None)
    requires_guidance = local_check == "review_cited_records" and mismatch is not None
    initial_state: InvestigationState = {"steps": ()}
    if resume_from is not None:
        initial_state = restore_lookup(resume_from, evidence, corpus, release)
    if fixed_lookup:
        if not requires_guidance:
            initial_state["tool"] = ToolFunction(name="read_evidence", arguments={"record_id": local_evidence_ids[0]})
        else:
            feature = {"snort_result": "Snort inspection mode", "connection_result": "connection logging"}
            initial_state["tool"] = ToolFunction(name="search_guidance", arguments={
                "query": f"{feature[mismatch.field]} {mismatch.observed.replace('_', ' ')}",
            })
    pause_after_lookup = checkpoint_context is not None and resume_from is None

    facts = {
        "status": case.status.value, "reason": case.reason,
        "available_evidence_ids": list(evidence_ids),
        "comparisons": [item.model_dump(mode="json") for item in evidence.comparisons],
        "local_check": {"check": local_check, "evidence_ids": list(local_evidence_ids)},
        "requires_guidance": requires_guidance,
    }

    def select_tool(_: InvestigationState) -> InvestigationState:
        started = perf_counter()
        try:
            response = model.chat([
                {"role": "system", "content": (
                    "You help investigate a firewall policy check. Call exactly one tool. "
                    "When requires_guidance is true, you MUST call search_guidance. "
                    "Its query must include the exact observed firewall result with spaces instead of "
                    "underscores and the relevant Cisco feature, such as Snort inspection mode or connection logging. "
                    "The local_check.check value 'review_cited_records' is a generic placeholder, "
                    "not a specific evidence collection or review check. "
                    "When local_check.check != 'review_cited_records', call read_evidence "
                    "with one of local_check.evidence_ids. "
                    "For other unresolved evidence, call read_evidence with a listed record ID."
                )},
                {"role": "user", "content": json.dumps(facts)},
            ], tools=TOOLS)
        except ModelError as error:
            return {"reason": error.reason, "steps": step("select_tool", started, "failed", usage=error.usage)}

        usage = response.get("usage")
        try:
            calls = response.get("tool_calls")
            if not isinstance(calls, list) or len(calls) != 1:
                raise ValueError("Expected one tool call")
            tool = ToolCall.model_validate(calls[0]).function
        except ValueError:
            return {"reason": "invalid_tool_call", "steps": step("select_tool", started, "failed", usage=usage)}
        return {"tool": tool, "steps": step("select_tool", started, usage=usage)}

    def use_tool(state: InvestigationState) -> InvestigationState:
        started = perf_counter()
        tool = state["tool"]
        try:
            if tool.name == "search_guidance":
                query = SearchArguments.model_validate(tool.arguments).query
                result = search_guidance(corpus, release, query)
                passages = tuple(match.passage for match in result.matches if match.passage.id in CHECKS_BY_PASSAGE)
                if not passages:
                    return {"reason": "no_guidance", "steps": step(tool.name, started, "failed")}
                return {
                    "tool_result": {"guidance": [item.model_dump(mode="json") for item in passages]},
                    "passages": passages,
                    "steps": step(tool.name, started),
                }

            asked = EvidenceArguments.model_validate(tool.arguments)
            record = evidence.read(asked.record_id)
            if requires_guidance:
                return {"reason": "guidance_required", "steps": step(tool.name, started, "failed")}
            return {
                "tool_result": record.model_dump(mode="json"),
                "steps": step(tool.name, started),
            }
        except (InputError, ValidationError):
            return {"reason": "invalid_tool_call", "steps": step(tool.name, started, "failed")}

    def draft_handoff(state: InvestigationState) -> InvestigationState:
        passages = state.get("passages", ())
        if requires_guidance and not passages:
            return {"reason": "guidance_required"}
        started = perf_counter()
        allowed_checks = {item.id: CHECKS_BY_PASSAGE[item.id] for item in passages}
        output_schema = HandoffDraft.model_json_schema()
        properties = output_schema["properties"]
        properties["check"] = {"type": "string"}
        properties["evidence_ids"]["items"]["enum"] = list(evidence_ids)
        if allowed_checks:
            properties["check"]["enum"] = sorted({check for checks in allowed_checks.values() for check in checks})
            properties["guidance_ids"]["items"]["enum"] = sorted(allowed_checks)
            properties["guidance_ids"]["minItems"] = 1
        else:
            properties["check"]["enum"] = [local_check]
            properties["evidence_ids"]["items"]["enum"] = list(local_evidence_ids)
            properties["guidance_ids"]["maxItems"] = 0
        context = {
            "verified_case": facts,
            "tool_result": state["tool_result"],
            "guidance_checks": allowed_checks,
            "default_check": local_check if not passages else None,
        }
        try:
            response = model.chat([
                {"role": "system", "content": (
                    "Choose one next check for the analyst. Use the provided check names and evidence IDs. "
                    "If guidance_checks has entries, cite the guidance ID that supports your check. "
                    "Otherwise use default_check and leave guidance_ids empty. Return the requested JSON object."
                )},
                {"role": "user", "content": json.dumps(context)},
            ], output_schema=output_schema)
        except ModelError as error:
            return {"reason": error.reason, "steps": step("draft_handoff", started, "failed", usage=error.usage)}

        usage = response.get("usage")
        try:
            content = response.get("content")
            if not isinstance(content, str) or len(content) > 4096 or response.get("tool_calls"):
                raise ValueError("Expected a bounded structured handoff")
            draft = HandoffDraft.model_validate(decode_json(content))
            if not set(draft.evidence_ids).issubset(evidence_ids):
                raise ValueError("The handoff cited an out-of-case record")
            if allowed_checks:
                if not draft.guidance_ids or any(draft.check not in allowed_checks.get(item, ()) for item in draft.guidance_ids):
                    raise ValueError("The handoff did not cite guidance for its selected check")
            elif (draft.guidance_ids or draft.check != local_check
                  or not set(draft.evidence_ids).issubset(local_evidence_ids)):
                raise ValueError("The handoff did not select the supported local check and evidence")
        except (ValueError, RecursionError):
            return {"reason": "invalid_handoff", "steps": step("draft_handoff", started, "failed", usage=usage)}

        return {"handoff": draft, "steps": step("draft_handoff", started, usage=usage)}

    graph = StateGraph(InvestigationState)
    graph.add_node("select_tool", select_tool)
    graph.add_node("use_tool", use_tool)
    graph.add_node("draft_handoff", draft_handoff)
    entry_node = "use_tool" if fixed_lookup else "select_tool"
    if resume_from is not None:
        entry_node = "draft_handoff"
    graph.add_edge(START, entry_node)
    graph.add_conditional_edges("select_tool", lambda state: END if "reason" in state else "use_tool")
    graph.add_conditional_edges("use_tool", lambda state: END if "reason" in state or pause_after_lookup else "draft_handoff")
    graph.add_edge("draft_handoff", END)
    with tracing_context(enabled=False):
        workflow = graph.compile()
        if resume_from is not None and claim_resume is not None:
            claim_resume()
        result = workflow.invoke(initial_state)

    if pause_after_lookup and "reason" not in result:
        tool = result["tool"].name
        ids = (tuple(passage.id for passage in result["passages"]) if tool == "search_guidance"
               else (result["tool_result"]["record_id"],))
        checkpoint = InvestigationCheckpoint(
            trace_id=trace_id, context_sha256=checkpoint_context, tool=tool, lookup_ids=ids, steps=result["steps"],
        )
        return InvestigationResult(
            **shared, mode="paused", reason="checkpointed_after_lookup", next_check=case.next_check,
            steps=result["steps"], checkpoint=checkpoint,
        )

    draft = result.get("handoff")
    if draft is None:
        return InvestigationResult(
            **shared, mode="rules_fallback", reason=result["reason"], next_check=case.next_check,
            steps=result["steps"],
        )
    return InvestigationResult(
        **shared, mode="assisted", reason="model_assisted", next_check=_HANDOFF_CHECK_TEXT[draft.check],
        evidence_ids=tuple(dict.fromkeys(draft.evidence_ids)),
        guidance=tuple(passage for passage in result.get("passages", ()) if passage.id in draft.guidance_ids),
        steps=result["steps"],
    )
