from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter

from sentinelai.records import Evidence, FtdEvent, validate_records
from sentinelai.triage import ConnectionReason, ConnectionResult, SnortResult, investigate


FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"


class Fixture(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Case(Fixture):
    id: str
    description: str
    provenance: Literal["synthetic"]
    alert_id: str = "r001"
    records: tuple[FtdEvent, ...]

    def evidence(self) -> tuple[Evidence, ...]:
        return validate_records([(f"record {index}", row) for index, row in enumerate(self.records, start=1)])


class Answer(Fixture):
    case_id: str
    snort_result: SnortResult
    connection_result: ConnectionResult
    connection_reason: ConnectionReason
    intrusion_id: str = "r001"
    connection_evidence_ids: tuple[str, ...] = ()
    related_ids: tuple[str, ...] = ()
    duplicate_records: int = 0


def load_cases() -> dict[str, Case]:
    cases = TypeAdapter(list[Case]).validate_json((FIXTURE_DIR / "cases.json").read_bytes())
    indexed = {case.id: case for case in cases}
    if len(indexed) != len(cases):
        raise ValueError("Bundled case IDs must be unique")
    return indexed


def evaluate() -> dict:
    cases = load_cases()
    answers = TypeAdapter(list[Answer]).validate_json((FIXTURE_DIR / "answers.json").read_bytes())
    if len(answers) != len(cases) or {answer.case_id for answer in answers} != cases.keys():
        raise ValueError("The answer key must have one entry per bundled case")

    rows = []
    for expected in answers:
        case = cases[expected.case_id]
        report = investigate(case.evidence(), case.alert_id)
        actual = Answer(
            case_id=case.id, snort_result=report.snort_result, connection_result=report.connection.outcome,
            connection_reason=report.connection.reason, intrusion_id=report.intrusion.id,
            connection_evidence_ids=report.connection.evidence_ids,
            related_ids=tuple(item.id for item in report.related), duplicate_records=report.duplicate_records,
        )
        mismatches = tuple(
            field for field in Answer.model_fields if getattr(actual, field) != getattr(expected, field)
        )
        rows.append({
            "case_id": case.id, "provenance": case.provenance, "passed": not mismatches,
            "mismatches": mismatches, "actual": actual.model_dump(mode="json"),
            "expected": expected.model_dump(mode="json"),
        })
    return {"passed": sum(row["passed"] for row in rows), "total": len(rows), "cases": rows}
