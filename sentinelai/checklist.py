from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sentinelai.policy import PolicyCheck, PolicyStatus, check_policy, validate_expected_results
from sentinelai.records import MAX_BYTES, Evidence, Identifier, InputError, WireText, WireTimestamp, decode_json
from sentinelai.triage import (
    TRIAGE_CHECK_TEXT, ConnectionResult, SnortResult, TriageCheckID, choose_next_check, investigate,
)


ChecklistID = Annotated[str, Field(strict=True, pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=80)]
CaseCheckID = Literal[TriageCheckID, "verify_test_coverage", "narrow_test_window"]
MAX_CHECKLIST_CASES = 200
_TRIAGE_CHECK_BY_TEXT = {text: check_id for check_id, text in TRIAGE_CHECK_TEXT.items()}


class ChecklistTooLarge(InputError):
    """The checklist exceeds the import limit."""


class ChecklistCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: ChecklistID
    device_uuid: WireText
    sid: Identifier
    expected_snort: SnortResult | None = None
    expected_connection: ConnectionResult | None = None

    @model_validator(mode="after")
    def validate_expectation(self) -> Self:
        validate_expected_results(self.expected_snort, self.expected_connection)
        return self

    @property
    def selector(self) -> tuple[str, int]:
        return self.device_uuid.casefold(), self.sid


class Checklist(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1"]
    id: ChecklistID
    cases: Annotated[tuple[ChecklistCase, ...], Field(min_length=1, max_length=MAX_CHECKLIST_CASES)]

    @model_validator(mode="after")
    def validate_unique_cases(self) -> Self:
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("Checklist case IDs must be unique")
        if len({case.selector for case in self.cases}) != len(self.cases):
            raise ValueError("Each checklist case must select a different device and SID pair")
        return self


class RunWindow(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    start: WireTimestamp
    end: WireTimestamp

    @model_validator(mode="after")
    def validate_order(self) -> Self:
        if self.start >= self.end:
            raise ValueError("The run start must be earlier than the run end")
        return self


class EvidenceReference(BaseModel):
    id: str
    location: str


class CaseResult(BaseModel):
    case_id: str
    status: PolicyStatus
    reason: Literal["checked", "no_intrusion", "multiple_intrusions"]
    evidence: tuple[EvidenceReference, ...]
    policy_check: PolicyCheck | None = None
    next_check: str

    @property
    def next_check_id(self) -> CaseCheckID:
        if self.reason == "no_intrusion":
            return "verify_test_coverage"
        if self.reason == "multiple_intrusions":
            return "narrow_test_window"
        return _TRIAGE_CHECK_BY_TEXT.get(self.next_check, "review_cited_records")


class ChecklistRun(BaseModel):
    checklist_id: str
    checklist_schema_version: Literal["1"]
    checklist_sha256: str
    window: RunWindow
    cases: tuple[CaseResult, ...]


def parse_checklist(raw: bytes) -> Checklist:
    if len(raw) > MAX_BYTES:
        raise ChecklistTooLarge("The checklist exceeds the 1 MiB import limit")
    try:
        payload = decode_json(raw.decode("utf-8-sig"))
    except InputError:
        raise
    except (ValueError, RecursionError) as error:
        raise InputError("Use a UTF-8 JSON checklist") from error
    try:
        return Checklist.model_validate(payload)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_context=False)[0]
        field = ".".join(str(part) for part in issue["loc"]) or "checklist"
        raise InputError(f"{field}: {issue['msg']}") from error


def load_checklist(path: Path) -> Checklist:
    with path.open("rb") as file:
        return parse_checklist(file.read(MAX_BYTES + 1))


def run_checklist(checklist: Checklist, records: tuple[Evidence, ...], window: RunWindow) -> ChecklistRun:
    references = {item.id: EvidenceReference(id=item.id, location=item.location) for item in records}
    intrusion_ids: dict[tuple[str, int], list[str]] = defaultdict(list)
    for item in records:
        event = item.record
        if (event.event_type == "intrusion" and event.device_uuid is not None and event.sid is not None
                and window.start <= event.timestamp < window.end):
            intrusion_ids[(event.device_uuid.casefold(), event.sid)].append(item.id)

    results = []
    for case in checklist.cases:
        candidates = intrusion_ids.get(case.selector, [])
        if not candidates:
            results.append(CaseResult(
                case_id=case.id, status=PolicyStatus.INCONCLUSIVE, reason="no_intrusion", evidence=(),
                next_check="Verify the test ran and the export covers its device, signature, and time window.",
            ))
        elif len(candidates) > 1:
            results.append(CaseResult(
                case_id=case.id, status=PolicyStatus.INCONCLUSIVE, reason="multiple_intrusions",
                evidence=tuple(references[item_id] for item_id in candidates),
                next_check="Use the test timestamps to narrow the run window or review the cited intrusion records.",
            ))
        else:
            report = investigate(records, candidates[0], expected_snort=case.expected_snort)
            check = check_policy(report, expected_snort=case.expected_snort,
                                 expected_connection=case.expected_connection)
            evidence_ids = [report.intrusion.id]
            for comparison in check.comparisons:
                evidence_ids.extend(comparison.evidence_ids)
            results.append(CaseResult(
                case_id=case.id, status=check.status, reason="checked", policy_check=check,
                evidence=tuple(references[item_id] for item_id in dict.fromkeys(evidence_ids)),
                next_check=TRIAGE_CHECK_TEXT[choose_next_check(
                    report.snort_result, report.connection, expected_snort=case.expected_snort,
                    check_connection=case.expected_connection is not None,
                    check_snort=case.expected_snort is not None,
                )],
            ))

    return ChecklistRun(
        checklist_id=checklist.id,
        checklist_schema_version=checklist.schema_version,
        checklist_sha256=sha256(checklist.model_dump_json().encode("utf-8")).hexdigest(),
        window=window,
        cases=tuple(results),
    )
