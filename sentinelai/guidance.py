import re
from collections import Counter
from collections.abc import Callable
from functools import partial
from math import log1p
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, TypeAdapter, model_validator

from sentinelai.records import InputError


FIXTURES = Path(__file__).resolve().parent / "fixtures"
RELEASE_PATTERN = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}")
WORD_PATTERN = re.compile(r"[a-z][a-z0-9]*")
STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "did", "do", "does", "fmc", "for", "from",
    "had", "has", "have", "how", "i", "if", "in", "interpret", "is", "it", "my", "of", "on", "or", "review", "should",
    "that", "the", "their", "there", "these", "this", "to", "was", "we", "were", "what", "when",
    "where", "which", "why", "with", "you",
})
MAX_MATCHES = 3


Check = Literal[
    "verify_inspection_mode", "verify_rule_action", "verify_connection_logging",
    "verify_connection_identity", "review_cited_records",
]
CHECK_TEXT: dict[Check, str] = {
    "verify_inspection_mode": "Verify the Snort inspection mode deployed on the device when the intrusion was logged.",
    "verify_rule_action": "Verify the effective action for the selected signature in the deployed intrusion policy.",
    "verify_connection_logging": "Check the export window and the connection logging settings for the rule or default action.",
    "verify_connection_identity": "Compare all four connection identity fields in the cited export records.",
    "review_cited_records": "Review the cited records and confirm that they cover the expected test.",
}
CHECKS_BY_PASSAGE: dict[str, tuple[Check, ...]] = {
    "fmc-77-inspection-mode": ("verify_inspection_mode", "verify_rule_action"),
    "fmc-71-inline-result": ("verify_inspection_mode", "verify_rule_action"),
    "fmc-77-connection-end": ("verify_connection_logging",),
    "fmc-71-connection-end": ("verify_connection_logging",),
    "fmc-77-connection-identity": ("verify_connection_identity",),
    "fmc-71-connection-identity": ("verify_connection_identity",),
}


class GuidancePassage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    release: str
    title: str
    text: str
    source_url: HttpUrl
    source_section: str


class GuidanceCorpus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    passages: tuple[GuidancePassage, ...]

    @model_validator(mode="after")
    def validate_passages(self) -> Self:
        if len({passage.id for passage in self.passages}) != len(self.passages):
            raise ValueError("Guidance passage IDs must be unique")
        return self


class GuidanceMatch(BaseModel):
    passage: GuidancePassage
    score: float
    matched_terms: tuple[str, ...]
    cosine_similarity: float | None = Field(default=None, exclude_if=lambda value: value is None)


class GuidanceResult(BaseModel):
    corpus_version: str
    release: str
    reason: Literal["matched", "unsupported_release", "insufficient_overlap", "insufficient_relevance"]
    matches: tuple[GuidanceMatch, ...] = ()


class GuidanceQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    release: str
    query: str
    relevant_ids: tuple[str, ...]


def load_corpus() -> GuidanceCorpus:
    return GuidanceCorpus.model_validate_json((FIXTURES / "cisco-guidance.json").read_bytes())


def keywords(text: str) -> set[str]:
    terms = set(WORD_PATTERN.findall(text.casefold())) - STOP_WORDS
    # A question about the final connection action can refer to end-of-connection logging.
    if "final" in terms and terms & {"connection", "session"}:
        terms.add("end")
    return terms


def search_guidance(corpus: GuidanceCorpus, release: str, query: str) -> GuidanceResult:
    query = query.strip()
    if not 1 <= len(query) <= 512:
        raise InputError("Use a guidance query between 1 and 512 characters")
    if not RELEASE_PATTERN.fullmatch(release):
        raise InputError("Specify the FMC release as major.minor, such as 7.7")

    documents = []
    for passage in corpus.passages:
        if passage.release == release:
            title = keywords(passage.title)
            documents.append((passage, title, title | keywords(passage.text)))
    if not documents:
        return GuidanceResult(corpus_version=corpus.version, release=release, reason="unsupported_release")

    query_terms = keywords(query)
    frequency = Counter(term for _, _, terms in documents for term in terms)
    matches = []
    for passage, title, terms in documents:
        shared = query_terms & terms
        # Multiple heading terms can identify a topic even when the words recur across passages.
        specific = any(frequency[term] == 1 for term in shared) or len(shared & title) >= 2
        if len(shared) < 2 or not specific:
            continue
        matched_terms = tuple(sorted(shared))
        score = sum(log1p((len(documents) - frequency[term] + 0.5) / (frequency[term] + 0.5))
                    for term in matched_terms)
        matches.append(GuidanceMatch(passage=passage, score=score, matched_terms=matched_terms))

    matches.sort(key=lambda match: (-match.score, match.passage.id))
    return GuidanceResult(
        corpus_version=corpus.version, release=release, reason="matched" if matches else "insufficient_overlap",
        matches=tuple(matches[:MAX_MATCHES]),
    )


def evaluate_guidance(
    corpus: GuidanceCorpus, search: Callable[[str, str], GuidanceResult] | None = None,
) -> dict:
    search = search or partial(search_guidance, corpus)
    questions = TypeAdapter(tuple[GuidanceQuestion, ...]).validate_json((FIXTURES / "guidance-queries.json").read_bytes())
    if len({item.id for item in questions}) != len(questions):
        raise ValueError("Guidance question IDs must be unique")

    passage_releases = {passage.id: passage.release for passage in corpus.passages}
    cases = []
    top1_hits = 0
    full_hits = 0
    abstained = 0
    relevant_retrieved = 0
    total_retrieved = 0
    for question in questions:
        if any(passage_releases.get(passage_id) != question.release for passage_id in question.relevant_ids):
            raise ValueError(f"Guidance answer key references an unknown or wrong-release passage for {question.id}")
        result = search(question.release, question.query)
        retrieved = tuple(match.passage.id for match in result.matches)
        expected = set(question.relevant_ids)
        relevant_retrieved += len(expected.intersection(retrieved))
        total_retrieved += len(retrieved)
        if expected:
            passed = expected.issubset(retrieved)
            full_hits += passed
            top1_hits += bool(retrieved and retrieved[0] in expected)
        else:
            passed = not retrieved
            abstained += passed
        cases.append({
            "id": question.id, "release": question.release, "query": question.query,
            "expected_ids": question.relevant_ids, "retrieved_ids": retrieved,
            "reason": result.reason, "passed": passed,
        })

    answerable = sum(bool(question.relevant_ids) for question in questions)
    return {
        "corpus_version": corpus.version, "top_k": MAX_MATCHES,
        "top1_hits": top1_hits, "full_hits": full_hits, "answerable": answerable,
        "abstained": abstained, "unanswerable": len(questions) - answerable,
        "relevant_retrieved": relevant_retrieved, "total_retrieved": total_retrieved,
        "passed": sum(case["passed"] for case in cases), "total": len(cases), "cases": cases,
    }
