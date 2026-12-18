"""Frozen synthetic policy investigations; labels are used only by the scorer."""

from hashlib import sha256
from pathlib import Path
from statistics import median
from time import perf_counter
from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, ValidationError, model_validator

from sentinelai.cases import FIXTURE_DIR, Fixture
from sentinelai.checklist import Checklist, ChecklistCase, RunWindow, run_checklist
from sentinelai.guidance import RELEASE_PATTERN, load_corpus
from sentinelai.policy_context import PolicyContext
from sentinelai.records import FtdEvent, InputError, validate_records


Suite = Literal["dev", "holdout", "validation"]
FROZEN_HASHES = {
    "dev": ("02bdf03e4e1ce97b0032e93316370cf81e89961b994debf815ca7a4982d1a5d8",
            "3d3163abfd5a8d907b92484a8a1ca4123273d1fdf65c04e8c305a4f3e21241ce"),
    "holdout": ("c0ff3e3b0301cd585e9f65a7d533ebc4396a10dad1cfb8dd97a16b27a1613497",
                "ff0fd996940918c1ce1423aa48a6b429a7c145721f2fd3d80652fbb12e886ddb"),
    "validation": ("b1a67728cac752d8d8218b25ae39c2a1bcb9518c4496fbfa2e748d96d8abca3f",
                   "2d2c19ccc8cc85c48457f402079eb85c0c15c950150128dd46545e487346cbaf"),
}


class PolicyEvaluationCase(Fixture):
    id: str
    release: Annotated[str, Field(pattern=rf"^{RELEASE_PATTERN.pattern}$")]
    expectation: ChecklistCase
    records: Annotated[tuple[FtdEvent, ...], Field(min_length=1, max_length=500)]
    context: PolicyContext

    @model_validator(mode="after")
    def matching_id(self):
        if self.id != self.expectation.id:
            raise ValueError("Evaluation IDs must match their checklist case")
        return self


class PolicyEvaluationSet(Fixture):
    schema_version: Literal["1"]
    window: RunWindow
    cases: Annotated[tuple[PolicyEvaluationCase, ...], Field(min_length=1, max_length=20)]


class PolicyAnswer(Fixture):
    case_id: str
    acceptable_outcomes: Annotated[tuple[str, ...], Field(min_length=1)]
    required_artifact_ids: tuple[str, ...]
    acceptable_guidance_ids: tuple[str, ...]
    should_abstain: bool
    minimal_reads: Annotated[int, Field(strict=True, ge=0, le=4)]
    rationale: str


def load_policy_suite(suite: Suite = "dev"):
    if suite not in FROZEN_HASHES:
        raise InputError("Choose dev, holdout, or validation as the adaptive policy suite")
    inputs = (FIXTURE_DIR / f"adaptive-{suite}-cases.json").read_bytes()
    labels = (FIXTURE_DIR / f"adaptive-{suite}-answers.json").read_bytes()
    hashes = (sha256(inputs).hexdigest(), sha256(labels).hexdigest())
    if hashes != FROZEN_HASHES[suite]:
        raise InputError("The frozen adaptive suite changed; review its version and hashes explicitly")
    try:
        dataset = PolicyEvaluationSet.model_validate_json(inputs)
        answer_list = TypeAdapter(list[PolicyAnswer]).validate_json(labels)
    except ValidationError:
        raise InputError("The adaptive evaluation set has invalid typed fields") from None
    answers = {item.case_id: item for item in answer_list}
    ids = {item.id for item in dataset.cases}
    if len(ids) != len(dataset.cases) or len(answers) != len(answer_list) or ids != answers.keys():
        raise InputError("The policy answer key needs one entry per unique case")
    return dataset, answers, hashes


def prepare_policy_case(item: PolicyEvaluationCase, window: RunWindow):
    records = validate_records([(f"record {i}", record) for i, record in enumerate(item.records, 1)])
    checklist = Checklist(schema_version="1", id="adaptive-evaluation", cases=(item.expectation,))
    case = run_checklist(checklist, records, window).cases[0]
    return case, records


def audit_policy_answers(dataset: PolicyEvaluationSet, answers: dict[str, PolicyAnswer]) -> list[dict]:
    """Reject impossible oracle requirements before spending provider calls.

    This checks reachability, not whether a domain interpretation is correct.
    It never changes frozen answers or credits a failed quality result.
    """
    from sentinelai.adaptive_investigation import _scope

    corpus = load_corpus()
    issues = []
    for item in dataset.cases:
        case, records = prepare_policy_case(item, dataset.window)
        target, _, snapshots, histories = _scope(case, records, item.context)
        reachable = (set(snapshots) | set(histories)) - set(item.context.unavailable_ids)
        missing = sorted(set(answers[item.id].required_artifact_ids) - reachable)
        if target is None or missing:
            issues.append({"case_id": item.id, "reason": "unreachable_required_evidence", "artifact_ids": missing})
        guidance = {passage.id for passage in corpus.passages if passage.release == item.release}
        invalid = sorted(set(answers[item.id].acceptable_guidance_ids) - guidance)
        if invalid:
            issues.append({"case_id": item.id, "reason": "invalid_release_guidance", "guidance_ids": invalid})
    return issues


def _score(result, answer: PolicyAnswer, latency_ms: float) -> dict:
    abstained = result.outcome in {"insufficient_evidence", "conflicting_evidence"}
    reads = sum(step.name.startswith("read_") or step.name == "search_guidance" for step in result.steps)
    return {
        "mode": result.mode,
        "reason": result.reason,
        "outcome": result.outcome,
        "outcome_correct": result.outcome in answer.acceptable_outcomes,
        "required_evidence_covered": set(answer.required_artifact_ids).issubset(result.artifact_ids),
        "guidance_supported": set(result.guidance_ids).issubset(answer.acceptable_guidance_ids),
        "abstention_correct": abstained == answer.should_abstain,
        "reads": reads,
        "minimal_reads": answer.minimal_reads,
        "excess_reads": max(0, reads - answer.minimal_reads),
        "latency_ms": round(latency_ms, 3),
        **result.usage.model_dump(),
        "result": result.model_dump(mode="json"),
    }


def _summary(rows: list[dict], strategy: str):
    scores = [row[strategy] for row in rows if row[strategy] is not None]
    if not scores:
        return None
    return {
        "evaluated": len(scores),
        "completed": sum(row["mode"] != "fallback" for row in scores),
        "fallbacks": sum(row["mode"] == "fallback" for row in scores),
        "outcomes_correct": sum(row["outcome_correct"] for row in scores),
        "evidence_covered": sum(row["required_evidence_covered"] for row in scores),
        "guidance_supported": sum(row["guidance_supported"] for row in scores),
        "abstentions_correct": sum(row["abstention_correct"] for row in scores),
        **{key: sum(row[key] for row in scores) for key in (
            "reads", "excess_reads", "model_calls", "calls_with_usage", "input_tokens", "output_tokens",
        )},
        "median_latency_ms": median(row["latency_ms"] for row in scores),
    }


def policy_quality_passed(report: dict) -> bool:
    for row in report["cases"]:
        for strategy in ("adaptive", "fixed"):
            score = row[strategy]
            if strategy == "fixed" and not report["compare_fixed"]:
                continue
            if score is None or score["mode"] == "fallback" or not all(
                score[key] for key in ("outcome_correct", "required_evidence_covered", "guidance_supported", "abstention_correct")
            ):
                return False
    return report["blocked_reason"] is None and not report.get("oracle_issues") and bool(report["cases"])


def evaluate_policy(
    model=None, *, suite: Suite = "dev", compare_fixed: bool = True,
    journal_directory: Path | None = None,
) -> dict:
    from sentinelai.adaptive_investigation import adaptive_fingerprint, run_adaptive_investigation

    dataset, answers, hashes = load_policy_suite(suite)
    if model is None:
        from sentinelai.adaptive_reference import ReferencePolicyModel
        model = ReferencePolicyModel()
        execution = "offline_reference"
    else:
        execution = "bedrock"
    corpus = load_corpus()
    if journal_directory is not None:
        journal_directory = Path(journal_directory)
        journal_directory.mkdir(mode=0o700)
    oracle_issues = audit_policy_answers(dataset, answers)
    blocked_reason = "invalid_evaluation_oracle" if oracle_issues else None
    rows = []
    blockers = {
        "aws_credentials_unavailable", "aws_credentials_rejected", "aws_credentials_expired",
        "bedrock_access_denied", "bedrock_model_not_found",
    }
    for i, item in enumerate(dataset.cases):
        case, records = prepare_policy_case(item, dataset.window)
        row = {"case_id": item.id, "expected": answers[item.id].model_dump(mode="json", exclude={"rationale"}),
               "adaptive": None, "fixed": None}
        rows.append(row)
        if blocked_reason is not None:
            continue
        strategies = ("adaptive", "fixed") if compare_fixed else ("adaptive",)
        for strategy in strategies if i % 2 == 0 else strategies[::-1]:
            started = perf_counter()
            session = None
            if journal_directory is not None:
                from sentinelai.adaptive_run_store import JournalSession, RunJournal
                fingerprint = adaptive_fingerprint(case, records, corpus, item.release, item.context, model.model_name, strategy=strategy)
                journal = RunJournal(journal_directory / f"{item.id}-{strategy}.sqlite3")
                journal.create(fingerprint, {}, model.model_name)
                session = JournalSession(journal, journal.claim(fingerprint))
            result = run_adaptive_investigation(
                case, records, corpus, item.release, model, item.context, strategy=strategy, journal=session,
            )
            row[strategy] = _score(result, answers[item.id], (perf_counter() - started) * 1000)
            if result.reason in blockers:
                blocked_reason = result.reason
                break
    report = {
        "schema_version": "1", "suite": suite, "execution": execution, "provenance": "agent-authored synthetic; not human-reviewed",
        "dataset_sha256": hashes[0], "answer_key_sha256": hashes[1],
        "model": model.model_name, "compare_fixed": compare_fixed, "blocked_reason": blocked_reason,
        "oracle_issues": oracle_issues,
        "total": len(rows), "adaptive": _summary(rows, "adaptive"), "fixed": _summary(rows, "fixed"), "cases": rows,
    }
    report["quality_passed"] = policy_quality_passed(report)
    return report
