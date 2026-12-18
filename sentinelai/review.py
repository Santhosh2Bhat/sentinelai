import os
import stat
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, TypeAdapter, ValidationError

from sentinelai.case_evidence import RecordID
from sentinelai.checklist import CaseResult, ChecklistRun
from sentinelai.guidance import (
    CHECK_TEXT, CHECKS_BY_PASSAGE, RELEASE_PATTERN, GuidancePassage, load_corpus,
)
from sentinelai.records import MAX_RECORDS, InputError, WireText, decode_json


MAX_REPORT_BYTES = 8 * 1024 * 1024
ReviewDecision = Literal["approve", "edit", "reject"]
SourceKind = Literal["checklist", "investigation"]
_INVALID_REPORT = "Use a valid checklist or investigation JSON report."
_CHECK_BY_TEXT = {text: check for check, text in CHECK_TEXT.items()}
_EVIDENCE_IDS = TypeAdapter(Annotated[tuple[RecordID, ...], Field(max_length=MAX_RECORDS)])
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


class GuidanceReference(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    release: str
    title: str
    source_url: HttpUrl
    source_section: str


class DraftRecommendation(BaseModel):
    model_config = ConfigDict(frozen=True)

    mode: Literal["rules", "rules_fallback", "assisted"]
    next_check: str
    evidence_ids: tuple[RecordID, ...] = ()
    guidance: tuple[GuidanceReference, ...] = ()


class ReviewRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    schema_version: Literal["1"] = "1"
    reviewed_at: datetime
    reviewer: str
    decision: ReviewDecision
    source_kind: SourceKind
    source_report_sha256: str
    trace_id: UUID | None = None
    note: str | None = None
    case: CaseResult
    draft: DraftRecommendation
    reviewed_next_check: str | None


class _InvestigationReport(BaseModel):
    case: CaseResult
    mode: Literal["rules_fallback", "assisted", "paused"]
    reason: WireText
    release: WireText
    corpus_version: WireText
    next_check: WireText
    evidence_ids: Annotated[tuple[RecordID, ...], Field(max_length=3)]
    guidance: Annotated[tuple[GuidancePassage, ...], Field(max_length=3)]
    trace_id: UUID | None = None


def _read_report(path: Path) -> bytes:
    try:
        initial = path.lstat()
    except (OSError, ValueError):
        raise InputError("Could not read the JSON report file.") from None
    if not stat.S_ISREG(initial.st_mode):
        raise InputError("Choose a regular JSON report file.")
    try:
        descriptor = os.open(path, os.O_RDONLY | _NOFOLLOW | _BINARY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as file:
            if not os.path.samestat(initial, os.fstat(file.fileno())):
                raise InputError("The JSON report changed while it was being opened.")
            raw = file.read(MAX_REPORT_BYTES + 1)
    except OSError:
        raise InputError("Could not read the JSON report file.") from None
    if len(raw) > MAX_REPORT_BYTES:
        raise InputError("The JSON report exceeds the 8 MiB review limit.")
    return raw


def _case_evidence(case: CaseResult) -> tuple[str, ...]:
    evidence_ids = _EVIDENCE_IDS.validate_python(tuple(reference.id for reference in case.evidence))
    if len(set(evidence_ids)) != len(evidence_ids) or not case.next_check.strip():
        raise InputError(_INVALID_REPORT)
    check = case.policy_check
    if case.reason == "checked":
        if check is None or check.status != case.status or any(
            not set(comparison.evidence_ids).issubset(evidence_ids) for comparison in check.comparisons
        ):
            raise InputError(_INVALID_REPORT)
    elif check is not None or case.status != "inconclusive":
        raise InputError(_INVALID_REPORT)
    return evidence_ids


def _investigation_draft(report: _InvestigationReport) -> DraftRecommendation:
    if report.mode == "paused" or report.reason == "checkpointed_after_lookup":
        raise InputError("Resume the paused investigation before recording a review.")
    if not RELEASE_PATTERN.fullmatch(report.release):
        raise InputError(_INVALID_REPORT)
    case_ids = _case_evidence(report.case)
    if report.mode == "rules_fallback":
        if (report.next_check != report.case.next_check or report.evidence_ids or report.guidance
                or report.reason == "model_assisted"):
            raise InputError("The investigation fallback does not match the checklist case.")
        return DraftRecommendation(mode=report.mode, next_check=report.next_check, evidence_ids=case_ids)

    check = _CHECK_BY_TEXT.get(report.next_check)
    cited_ids = set(report.evidence_ids)
    if (report.case.status == "pass" or report.reason != "model_assisted" or check is None
            or not cited_ids or len(cited_ids) != len(report.evidence_ids) or not cited_ids.issubset(case_ids)):
        raise InputError("The investigation draft has invalid recommendations or evidence citations.")
    if not report.guidance and check != "review_cited_records":
        raise InputError("The investigation draft has invalid guidance citations.")

    references: list[GuidanceReference] = []
    if report.guidance:
        corpus = load_corpus()
        canonical = {passage.id: passage for passage in corpus.passages if passage.release == report.release}
        unique_ids = {passage.id for passage in report.guidance}
        if report.corpus_version != corpus.version or len(unique_ids) != len(report.guidance) or any(
            citation != canonical.get(citation.id) or check not in CHECKS_BY_PASSAGE.get(citation.id, ())
            for citation in report.guidance
        ):
            raise InputError("The investigation draft has invalid guidance citations.")
        references = [GuidanceReference.model_validate(passage, from_attributes=True) for passage in report.guidance]
    return DraftRecommendation(
        mode=report.mode, next_check=report.next_check, evidence_ids=report.evidence_ids, guidance=tuple(references),
    )


def _project_report(raw: bytes, case_id: str) -> tuple[SourceKind, CaseResult, DraftRecommendation, UUID | None]:
    try:
        data = decode_json(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise InputError(_INVALID_REPORT) from None
    if not isinstance(data, dict) or ("case" in data) == ("cases" in data):
        raise InputError(_INVALID_REPORT)
    try:
        if "case" in data:
            investigation = _InvestigationReport.model_validate(data)
            if investigation.case.case_id != case_id:
                raise InputError("Choose the exact case ID from the report.")
            return "investigation", investigation.case, _investigation_draft(investigation), investigation.trace_id

        checklist = ChecklistRun.model_validate(data)
        matches = [case for case in checklist.cases if case.case_id == case_id]
        if len(matches) != 1:
            raise InputError("Choose a case ID that appears exactly once in the report.")
        case = matches[0]
        draft = DraftRecommendation(mode="rules", next_check=case.next_check, evidence_ids=_case_evidence(case))
        return "checklist", case, draft, None
    except ValidationError:
        raise InputError(_INVALID_REPORT) from None


def _review_text(value: str, label: str, limit: int) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not 1 <= len(text) <= limit:
        raise InputError(f"Use a {label} between 1 and {limit} characters.")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise InputError(f"Use UTF-8 text for the {label}.") from None
    return text


def _write_exclusive(path: Path, content: bytes) -> None:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    except FileExistsError:
        raise InputError("Choose a new review output path. That path is already occupied.") from None
    except (OSError, ValueError):
        raise InputError("Could not create the review output file.") from None
    owner = None
    try:
        with os.fdopen(descriptor, "wb") as file:
            owner = os.fstat(file.fileno())
            if hasattr(os, "fchmod"):
                os.fchmod(file.fileno(), 0o600)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
    except BaseException as error:
        if owner is not None:
            try:
                if os.path.samestat(owner, path.lstat()):
                    path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                raise InputError("Could not remove the incomplete review output file.") from None
        if isinstance(error, OSError):
            raise InputError("Could not write the review output file.") from None
        raise


def build_review(
    raw: bytes, *, case_id: str, reviewer: str, decision: ReviewDecision,
    note: str | None = None, next_check: str | None = None,
) -> ReviewRecord:
    """Validate one supplied report and build a human review of its next check."""
    if len(raw) > MAX_REPORT_BYTES:
        raise InputError("The JSON report exceeds the 8 MiB review limit.")
    if decision not in ("approve", "edit", "reject"):
        raise InputError("Choose approve, edit, or reject for the review decision.")
    if (decision == "edit") != (next_check is not None):
        raise InputError("Provide a replacement next check for an edit only.")
    reviewer = _review_text(reviewer, "reviewer label", 120)
    note = _review_text(note, "review note", 2000) if note is not None else None
    edited_check = _review_text(next_check, "replacement next check", 512) if next_check is not None else None

    source_kind, case, draft, trace_id = _project_report(raw, case_id)
    record = ReviewRecord(
        reviewed_at=datetime.now(UTC), reviewer=reviewer, decision=decision, source_kind=source_kind,
        source_report_sha256=sha256(raw).hexdigest(), trace_id=trace_id, note=note, case=case, draft=draft,
        reviewed_next_check=draft.next_check if decision == "approve" else edited_check,
    )
    try:
        record.model_dump_json()
    except ValueError:
        raise InputError("The review contains text that cannot be saved as UTF-8 JSON.") from None
    return record


def record_review(
    report_path: Path, output: Path, *, case_id: str, reviewer: str, decision: ReviewDecision,
    note: str | None = None, next_check: str | None = None,
) -> ReviewRecord:
    """Save a local human disposition for one case's recorded next check."""
    record = build_review(
        _read_report(report_path), case_id=case_id, reviewer=reviewer, decision=decision,
        note=note, next_check=next_check,
    )
    content = (record.model_dump_json(indent=2) + "\n").encode("utf-8")
    _write_exclusive(output, content)
    return record
