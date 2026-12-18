from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinelai.checklist import CaseResult
from sentinelai.policy import Comparison
from sentinelai.records import Evidence, InputError


RecordID = Annotated[str, Field(strict=True, pattern=r"^r[0-9]{3}$")]


class EvidenceArguments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    record_id: RecordID


class CaseEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    record_id: RecordID
    event_type: Literal["intrusion", "connection_start", "connection_end"]
    comparisons: tuple[Comparison, ...]


class _ScopedComparison(Comparison):
    model_config = ConfigDict(frozen=True)


class CaseEvidenceLookup:
    """Expose the minimum verified facts from the selected checklist case."""

    def __init__(self, case: CaseResult, records: tuple[Evidence, ...]) -> None:
        cited_ids = {reference.id for reference in case.evidence}
        self._event_types = MappingProxyType({
            item.id: item.record.event_type for item in records if item.id in cited_ids
        })
        self._evidence_ids = tuple(sorted(self._event_types))
        comparisons = () if case.policy_check is None else case.policy_check.comparisons
        self._comparisons: tuple[Comparison, ...] = tuple(
            _ScopedComparison(
                field=comparison.field,
                expected=comparison.expected,
                observed=comparison.observed,
                status=comparison.status,
                evidence_ids=tuple(
                    record_id for record_id in comparison.evidence_ids if record_id in self._event_types
                ),
            )
            for comparison in comparisons
        )

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return self._evidence_ids

    @property
    def comparisons(self) -> tuple[Comparison, ...]:
        return self._comparisons

    def read(self, record_id: RecordID) -> CaseEvidence:
        event_type = self._event_types.get(record_id) if isinstance(record_id, str) else None
        if event_type is None:
            raise InputError("That record is not available in the selected case.")
        return CaseEvidence(
            record_id=record_id,
            event_type=event_type,
            comparisons=tuple(comparison for comparison in self._comparisons if record_id in comparison.evidence_ids),
        )
