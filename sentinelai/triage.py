from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel

from sentinelai.records import Evidence, FtdEvent, InputError


TriageCheckID = Literal[
    "get_connection_identity", "compare_end_actions", "review_connection_end_action",
    "look_for_connection_end", "review_inline_result", "verify_inspection_mode", "verify_rule_action",
    "review_cited_records",
]
TRIAGE_CHECK_TEXT: dict[TriageCheckID, str] = {
    "get_connection_identity": "Retrieve the four connection identity fields from the intrusion event export.",
    "compare_end_actions": "Compare the cited end events in FMC before stating a connection outcome.",
    "review_connection_end_action": "Review the action field of the cited connection end event in FMC.",
    "look_for_connection_end": "Look for the associated connection end event in FMC or the approved export.",
    "review_inline_result": "Review the selected intrusion event's Inline Result in FMC.",
    "verify_inspection_mode": "If you expected the rule to enforce, review the deployed inspection mode and policy in FMC.",
    "verify_rule_action": "Verify the deployed intrusion rule action for the selected signature in FMC.",
    "review_cited_records": "Review the cited intrusion and connection events before sharing the handoff.",
}


class SnortResult(StrEnum):
    ALERT_ONLY = "alert_only"
    DROP = "drop"
    BLOCK = "block"
    REJECT = "reject"
    PARTIAL_BLOCK = "partial_block"
    WOULD_DROP = "would_drop"
    WOULD_BLOCK = "would_block"
    WOULD_REJECT = "would_reject"
    UNKNOWN = "unknown"


class ConnectionResult(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


class ConnectionReason(StrEnum):
    END_EVENT = "end_event"
    START_ONLY = "start_only"
    MISSING_IDENTITY = "missing_identity"
    NO_MATCH = "no_match"
    CONFLICTING_END_EVENTS = "conflicting_end_events"
    MISSING_OR_UNSUPPORTED_ACTION = "missing_or_unsupported_action"


class EvidenceView(BaseModel):
    id: str
    location: str
    event: FtdEvent


class ConnectionAssessment(BaseModel):
    outcome: ConnectionResult
    reason: ConnectionReason
    explanation: str
    evidence_ids: tuple[str, ...] = ()


class TriageReport(BaseModel):
    intrusion: EvidenceView
    snort_result: SnortResult
    snort_explanation: str
    connection: ConnectionAssessment
    related: tuple[EvidenceView, ...]
    duplicate_records: int
    next_check: str


SNORT_EXPLANATIONS = {
    SnortResult.ALERT_ONLY: "Snort logged a rule match. The reported action is alert only.",
    SnortResult.DROP: "Snort reports dropping the packet that triggered this event. Drop is a packet action.",
    SnortResult.BLOCK: "Snort reports blocking the triggering packet and subsequent packets in this connection.",
    SnortResult.REJECT: "Snort reports rejecting the matching packet and blocking further traffic for this connection.",
    SnortResult.PARTIAL_BLOCK: "Snort reports a partial block. The triggering packet may have passed before the connection was blocked.",
    SnortResult.WOULD_DROP: "Snort reports that it would drop the packet. This event does not report an enforced drop.",
    SnortResult.WOULD_BLOCK: "Snort reports that it would block the connection. This event does not report an enforced block.",
    SnortResult.WOULD_REJECT: "Snort reports that it would reject the packet. This event does not report an enforced rejection.",
    SnortResult.UNKNOWN: "The selected intrusion event has no supported Snort 3 Inline Result.",
}
INLINE_RESULTS = {
    result.value.replace("_", " "): result
    for result in SnortResult
    if result not in {SnortResult.UNKNOWN, SnortResult.ALERT_ONLY}
}
INLINE_RESULTS["alert"] = SnortResult.ALERT_ONLY
CONNECTION_ACTIONS = {
    "allow": ConnectionResult.ALLOWED,
    "block": ConnectionResult.BLOCKED,
    "block with reset": ConnectionResult.BLOCKED,
}


def normalize_label(value: str | None) -> str:
    return " ".join(value.casefold().split()) if value else ""


def evidence_view(item: Evidence) -> EvidenceView:
    return EvidenceView(id=item.id, location=item.location, event=item.record)


def connection_key(record: FtdEvent) -> tuple[str, datetime, int, int] | None:
    device = record.device_uuid
    first_packet = record.first_packet_time
    instance = record.connection_instance_id
    counter = record.connection_counter
    if device is None or first_packet is None or instance is None or counter is None:
        return None
    return device.casefold(), first_packet.astimezone(UTC), instance, counter


def related_evidence(target: Evidence, records: tuple[Evidence, ...]) -> tuple[tuple[Evidence, ...], int]:
    reference = connection_key(target.record)
    if reference is None:
        return (), 0
    seen = {target.record}
    related = []
    duplicates = 0
    for item in records:
        if item.id == target.id or connection_key(item.record) != reference:
            continue
        if item.record in seen:
            duplicates += 1
            continue
        seen.add(item.record)
        related.append(item)
    return tuple(sorted(related, key=lambda item: (item.record.timestamp, item.id))), duplicates


def assess_connection(target: Evidence, related: tuple[Evidence, ...]) -> ConnectionAssessment:
    if connection_key(target.record) is None:
        return ConnectionAssessment(
            outcome=ConnectionResult.UNKNOWN, reason=ConnectionReason.MISSING_IDENTITY,
            explanation="The selected intrusion event is missing part of Cisco's connection identity.",
        )
    ends = tuple(item for item in related if item.record.event_type == "connection_end")
    if not ends:
        starts = tuple(item.id for item in related if item.record.event_type == "connection_start")
        if starts:
            return ConnectionAssessment(
                outcome=ConnectionResult.UNKNOWN, reason=ConnectionReason.START_ONLY, evidence_ids=starts,
                explanation="The matching connection was logged at its start. No end event is available in the export.",
            )
        return ConnectionAssessment(
            outcome=ConnectionResult.UNKNOWN, reason=ConnectionReason.NO_MATCH,
            explanation="No connection event in this export matches all four identity fields.",
        )
    outcomes = {CONNECTION_ACTIONS.get(normalize_label(item.record.action)) for item in ends}
    end_ids = tuple(item.id for item in ends)
    if ConnectionResult.ALLOWED in outcomes and ConnectionResult.BLOCKED in outcomes:
        return ConnectionAssessment(
            outcome=ConnectionResult.NEEDS_REVIEW, reason=ConnectionReason.CONFLICTING_END_EVENTS,
            evidence_ids=end_ids, explanation="Matching connection end events report different outcomes.",
        )
    if None in outcomes:
        return ConnectionAssessment(
            outcome=ConnectionResult.UNKNOWN, reason=ConnectionReason.MISSING_OR_UNSUPPORTED_ACTION,
            evidence_ids=end_ids, explanation="A matching end event has no supported connection action.",
        )
    outcome = ConnectionResult.ALLOWED if ConnectionResult.ALLOWED in outcomes else ConnectionResult.BLOCKED
    return ConnectionAssessment(
        outcome=outcome, reason=ConnectionReason.END_EVENT, evidence_ids=end_ids,
        explanation=f"The matching connection end event reports the connection as {outcome}.",
    )


def choose_next_check(
    snort: SnortResult, connection: ConnectionAssessment, *, expected_snort: SnortResult | None = None,
    check_connection: bool = True, check_snort: bool = True,
) -> TriageCheckID:
    if check_connection:
        if connection.reason == ConnectionReason.MISSING_IDENTITY:
            return "get_connection_identity"
        if connection.reason == ConnectionReason.CONFLICTING_END_EVENTS:
            return "compare_end_actions"
        if connection.reason == ConnectionReason.MISSING_OR_UNSUPPORTED_ACTION:
            return "review_connection_end_action"
        if connection.outcome == ConnectionResult.UNKNOWN:
            return "look_for_connection_end"
    if check_snort:
        if snort == SnortResult.UNKNOWN:
            return "review_inline_result"
        if snort in {SnortResult.WOULD_DROP, SnortResult.WOULD_BLOCK, SnortResult.WOULD_REJECT}:
            return "verify_inspection_mode"
        if snort == SnortResult.ALERT_ONLY and expected_snort in {
            SnortResult.DROP, SnortResult.BLOCK, SnortResult.REJECT, SnortResult.PARTIAL_BLOCK,
        }:
            return "verify_rule_action"
    return "review_cited_records"


def next_check(
    snort: SnortResult, connection: ConnectionAssessment, *, expected_snort: SnortResult | None = None,
) -> str:
    return TRIAGE_CHECK_TEXT[choose_next_check(snort, connection, expected_snort=expected_snort)]


def investigate(
    records: tuple[Evidence, ...], alert_id: str, *, expected_snort: SnortResult | None = None,
) -> TriageReport:
    target = next((item for item in records if item.id == alert_id), None)
    if target is None:
        raise InputError("The selected record ID is not in the file")
    if target.record.event_type != "intrusion":
        raise InputError("Select a Cisco FTD intrusion event")
    related, duplicates = related_evidence(target, records)
    snort_result = INLINE_RESULTS.get(normalize_label(target.record.inline_result), SnortResult.UNKNOWN)
    connection = assess_connection(target, related)
    return TriageReport(
        intrusion=evidence_view(target), snort_result=snort_result,
        snort_explanation=SNORT_EXPLANATIONS[snort_result], connection=connection,
        related=tuple(evidence_view(item) for item in related), duplicate_records=duplicates,
        next_check=next_check(snort_result, connection, expected_snort=expected_snort),
    )
