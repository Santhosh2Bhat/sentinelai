from __future__ import annotations

from hashlib import sha256
from statistics import median
from time import perf_counter
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import Field, TypeAdapter

from sentinelai.cases import FIXTURE_DIR, Fixture
from sentinelai.checklist import CaseResult, Checklist, ChecklistCase, ChecklistID, RunWindow, run_checklist
from sentinelai.guidance import RELEASE_PATTERN, load_corpus
from sentinelai.policy import PolicyStatus
from sentinelai.records import MAX_RECORDS, FtdEvent, InputError, validate_records

if TYPE_CHECKING:
    from sentinelai.investigation import InvestigationModel, InvestigationResult


_CLOUD_BLOCKERS = {
    "aws_credentials_expired", "aws_credentials_rejected", "aws_credentials_unavailable",
    "bedrock_access_denied", "bedrock_model_not_found",
}
_ABSTENTION_REASONS = {"not_required", "no_case_evidence", "no_guidance", "ambiguous_case_evidence"}
_USAGE_FIELDS = ("model_calls", "calls_with_usage", "input_tokens", "output_tokens")
EvaluationSuite = Literal["regression", "audit"]
_SUITE_FILES = {
    "regression": ("investigation-cases.json", "investigation-answers.json"),
    "audit": ("investigation-audit-cases.json", "investigation-audit-answers.json"),
}


class EvaluationCase(Fixture):
    expectation: ChecklistCase
    release: Annotated[str, Field(pattern=rf"^{RELEASE_PATTERN.pattern}$")]
    records: Annotated[tuple[FtdEvent, ...], Field(min_length=1, max_length=MAX_RECORDS)]


class EvaluationSet(Fixture):
    version: Literal["1"]
    window: RunWindow
    cases: Annotated[tuple[EvaluationCase, ...], Field(min_length=1, max_length=20)]


class EvaluationAnswer(Fixture):
    case_id: ChecklistID
    status: PolicyStatus
    observed: dict[Literal["snort_result", "connection_result"], str]
    evidence_ids: tuple[str, ...]
    acceptable_checks: Annotated[tuple[str, ...], Field(min_length=1)]
    acceptable_guidance_ids: tuple[str, ...]
    should_abstain: bool


def load_evaluation_set(suite: EvaluationSuite = "regression") -> tuple[EvaluationSet, dict[str, EvaluationAnswer], str, str]:
    if suite not in _SUITE_FILES:
        raise InputError("Choose the regression or audit investigation suite")
    cases_file, answers_file = _SUITE_FILES[suite]
    inputs = (FIXTURE_DIR / cases_file).read_bytes()
    key = (FIXTURE_DIR / answers_file).read_bytes()
    dataset = EvaluationSet.model_validate_json(inputs)
    answers = TypeAdapter(list[EvaluationAnswer]).validate_json(key)
    cases = {item.expectation.id for item in dataset.cases}
    indexed = {answer.case_id: answer for answer in answers}
    if len(cases) != len(dataset.cases) or len(answers) != len(indexed) or cases != indexed.keys():
        raise InputError("The investigation answer key needs one entry per unique case")
    return dataset, indexed, sha256(inputs).hexdigest(), sha256(key).hexdigest()


def score_findings(case: CaseResult, answer: EvaluationAnswer) -> dict:
    comparisons = case.policy_check.comparisons if case.policy_check is not None else ()
    observed = {item.field: item.observed for item in comparisons}
    evidence_ids = tuple(item.id for item in case.evidence)
    findings_correct = case.status == answer.status and observed == answer.observed
    return {
        "status": case.status.value,
        "observed": observed,
        "evidence_ids": evidence_ids,
        "findings_correct": findings_correct,
        "evidence_correct": evidence_ids == answer.evidence_ids,
    }


def _score_recommendation(
    result: InvestigationResult,
    case: CaseResult,
    answer: EvaluationAnswer,
    baseline_check: str,
    release: str,
    latency_ms: float,
) -> dict:
    guidance_ids = tuple(passage.id for passage in result.guidance)
    supported_citations = (
        (result.mode != "assisted" or bool(result.evidence_ids))
        and set(result.evidence_ids).issubset(answer.evidence_ids)
        and set(guidance_ids).issubset(answer.acceptable_guidance_ids)
        and all(passage.release == release for passage in result.guidance)
    )
    chosen_check = baseline_check if result.mode == "rules_fallback" else result.next_check_id
    return {
        **score_findings(result.case, answer),
        "mode": result.mode,
        "reason": result.reason,
        "baseline_preserved": result.case == case,
        "next_check_id": chosen_check,
        "check_correct": chosen_check in answer.acceptable_checks,
        "recommendation_evidence_ids": result.evidence_ids,
        "guidance_ids": guidance_ids,
        "supported_citations": supported_citations,
        "correct_abstention": answer.should_abstain and result.reason in _ABSTENTION_REASONS,
        **result.usage.model_dump(),
        "latency_ms": round(latency_ms, 3),
        "steps": [step.model_dump(mode="json") for step in result.steps],
    }


def _summarize_recommendations(rows: list[dict], strategy: Literal["agent", "fixed"]) -> dict:
    evaluated = [row for row in rows if row[strategy] is not None]
    scores = [row[strategy] for row in evaluated]
    assisted = [score for score in scores if score["mode"] == "assisted"]
    return {
        "evaluated": len(scores),
        "assisted": len(assisted),
        "fallback": len(scores) - len(assisted),
        "findings_correct": sum(score["findings_correct"] for score in scores),
        "evidence_correct": sum(score["evidence_correct"] for score in scores),
        "findings_preserved": sum(score["baseline_preserved"] for score in scores),
        "checks_correct": sum(score["check_correct"] for score in scores),
        "assisted_checks_correct": sum(score["check_correct"] for score in assisted),
        "unsupported_citations": sum(not score["supported_citations"] for score in assisted),
        "correct_abstentions": sum(score["correct_abstention"] for score in scores),
        "abstention_cases": sum(row["expected"]["should_abstain"] for row in evaluated),
        **{field: sum(score[field] for score in scores) for field in _USAGE_FIELDS},
        "median_latency_ms": median(score["latency_ms"] for score in scores) if scores else None,
    }


def _paired_check_scores(rows: list[dict]) -> dict[str, int]:
    pairs = [
        (row["fixed"]["check_correct"], row["agent"]["check_correct"])
        for row in rows
        if row["fixed"] is not None and row["agent"] is not None
    ]
    return {
        "paired_cases": len(pairs),
        "fixed_checks_correct": sum(fixed for fixed, _ in pairs),
        "agent_checks_correct": sum(agent for _, agent in pairs),
        "agent_only_correct": sum(agent and not fixed for fixed, agent in pairs),
        "fixed_only_correct": sum(fixed and not agent for fixed, agent in pairs),
    }


def evaluate_investigations(
    model: InvestigationModel | None = None, *, compare_fixed: bool = False,
    suite: EvaluationSuite = "regression",
) -> dict:
    if compare_fixed and model is None:
        raise InputError("The fixed-evidence comparison requires a model")

    dataset, answers, dataset_digest, key_digest = load_evaluation_set(suite)
    corpus = load_corpus()
    if model is not None:
        from sentinelai.investigation import run_investigation
    strategies = ("agent", "fixed") if compare_fixed else ("agent",)
    rows = []
    blocked_reason = None
    for index, item in enumerate(dataset.cases):
        case_id = item.expectation.id
        answer = answers[case_id]
        records = validate_records([(f"record {i}", record) for i, record in enumerate(item.records, 1)])
        checklist = Checklist(id="investigation-eval", schema_version="1", cases=(item.expectation,))
        started = perf_counter()
        case = run_checklist(checklist, records, dataset.window).cases[0]
        rule_latency = (perf_counter() - started) * 1000
        baseline_check = "no_action_required" if case.status == PolicyStatus.PASS else case.next_check_id
        row = {
            "case_id": case_id,
            "release": item.release,
            "expected": answer.model_dump(mode="json", exclude={"case_id"}),
            "rules": {
                **score_findings(case, answer),
                "next_check_id": baseline_check,
                "check_correct": baseline_check in answer.acceptable_checks,
                "latency_ms": round(rule_latency, 3),
            },
            "agent": None,
            "fixed": None,
        }
        rows.append(row)
        if model is None or blocked_reason is not None:
            continue

        # Alternate which variant runs first to reduce systematic order effects.
        case_order = strategies if index % 2 == 0 else strategies[::-1]
        for strategy in case_order:
            started = perf_counter()
            if strategy == "fixed":
                result = run_investigation(case, records, corpus, item.release, model, fixed_lookup=True)
            else:
                result = run_investigation(case, records, corpus, item.release, model)
            latency_ms = (perf_counter() - started) * 1000
            row[strategy] = _score_recommendation(result, case, answer, baseline_check, item.release, latency_ms)
            if result.reason in _CLOUD_BLOCKERS:
                blocked_reason = result.reason
                break

    rule_scores = [row["rules"] for row in rows]
    return {
        "suite": suite,
        "dataset_version": dataset.version,
        "dataset_sha256": dataset_digest,
        "answer_key_sha256": key_digest,
        "guidance_corpus_version": corpus.version,
        "provenance": "synthetic",
        "model": model.model_name if model is not None else None,
        "blocked_reason": blocked_reason,
        "rules": {
            "total": len(rows),
            "findings_correct": sum(score["findings_correct"] for score in rule_scores),
            "evidence_correct": sum(score["evidence_correct"] for score in rule_scores),
            "checks_correct": sum(score["check_correct"] for score in rule_scores),
            "median_latency_ms": median(score["latency_ms"] for score in rule_scores),
        },
        "agent": _summarize_recommendations(rows, "agent") if model is not None else None,
        "fixed": _summarize_recommendations(rows, "fixed") if compare_fixed else None,
        "comparison": _paired_check_scores(rows) if compare_fixed else None,
        "cases": rows,
    }


def passes_quality_gate(report: dict) -> bool:
    """Require useful assistance on actionable cases and explicit deferral on others."""
    for strategy in ("agent", "fixed"):
        if report[strategy] is None:
            continue
        for row in report["cases"]:
            score = row[strategy]
            if score is None or not score["check_correct"] or not score["supported_citations"]:
                return False
            if row["expected"]["should_abstain"]:
                if not score["correct_abstention"]:
                    return False
            elif score["mode"] != "assisted":
                return False
    return report["agent"] is not None
