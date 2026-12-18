from enum import StrEnum
from typing import Literal

from pydantic import BaseModel

from sentinelai.records import InputError
from sentinelai.triage import ConnectionResult, SnortResult, TriageReport


EXPECTED_SNORT = tuple(result for result in SnortResult if result != SnortResult.UNKNOWN)
EXPECTED_CONNECTION = (ConnectionResult.ALLOWED, ConnectionResult.BLOCKED)


class PolicyStatus(StrEnum):
    PASS = "pass"
    MISMATCH = "mismatch"
    INCONCLUSIVE = "inconclusive"


class Comparison(BaseModel):
    field: Literal["snort_result", "connection_result"]
    expected: str
    observed: str
    status: PolicyStatus
    evidence_ids: tuple[str, ...]


class PolicyCheck(BaseModel):
    status: PolicyStatus
    comparisons: tuple[Comparison, ...]


def validate_expected_results(
    expected_snort: SnortResult | None, expected_connection: ConnectionResult | None,
) -> None:
    if expected_snort is None and expected_connection is None:
        raise InputError("Provide at least one expected outcome")
    if expected_snort is not None and expected_snort not in EXPECTED_SNORT:
        raise InputError("Choose a supported Snort result as the expectation")
    if expected_connection is not None and expected_connection not in EXPECTED_CONNECTION:
        raise InputError("Choose allowed or blocked as the expected connection action")


def compare(
    field: Literal["snort_result", "connection_result"],
    expected: str,
    observed: str,
    evidence_ids: tuple[str, ...],
    *,
    conclusive: bool,
) -> Comparison:
    if not conclusive:
        status = PolicyStatus.INCONCLUSIVE
    elif expected == observed:
        status = PolicyStatus.PASS
    else:
        status = PolicyStatus.MISMATCH
    return Comparison(field=field, expected=expected, observed=observed, status=status, evidence_ids=evidence_ids)


def check_policy(
    report: TriageReport,
    *,
    expected_snort: SnortResult | None = None,
    expected_connection: ConnectionResult | None = None,
) -> PolicyCheck:
    validate_expected_results(expected_snort, expected_connection)
    comparisons = []
    if expected_snort is not None:
        comparisons.append(compare(
            "snort_result", expected_snort, report.snort_result, (report.intrusion.id,),
            conclusive=report.snort_result in EXPECTED_SNORT,
        ))
    if expected_connection is not None:
        comparisons.append(compare(
            "connection_result", expected_connection, report.connection.outcome, report.connection.evidence_ids,
            conclusive=report.connection.outcome in EXPECTED_CONNECTION,
        ))
    statuses = {comparison.status for comparison in comparisons}
    if PolicyStatus.MISMATCH in statuses:
        status = PolicyStatus.MISMATCH
    elif PolicyStatus.INCONCLUSIVE in statuses:
        status = PolicyStatus.INCONCLUSIVE
    else:
        status = PolicyStatus.PASS
    return PolicyCheck(status=status, comparisons=tuple(comparisons))
