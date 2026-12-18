from collections.abc import Callable
from math import fsum

from sentinelai.guidance import MAX_MATCHES, GuidanceCorpus, GuidanceMatch, GuidanceResult, keywords, search_guidance


MIN_COSINE_SIMILARITY = 0.30
RRF_OFFSET = 60
Embedding = tuple[float, ...]


class HybridGuidance:
    def __init__(self, corpus: GuidanceCorpus, encode: Callable[[tuple[str, ...]], tuple[Embedding, ...]]) -> None:
        self._corpus = corpus
        self._encode = encode
        self._release_vectors: dict[str, tuple[Embedding, ...]] = {}

    def search(self, release: str, query: str) -> GuidanceResult:
        lexical = search_guidance(self._corpus, release, query)
        if lexical.reason == "unsupported_release" or not keywords(query):
            return lexical

        passages = tuple(passage for passage in self._corpus.passages if passage.release == release)
        if release not in self._release_vectors:
            self._release_vectors[release] = self._encode(
                tuple(f"{passage.title}\n{passage.text}" for passage in passages),
            )
        (query_vector,) = self._encode((query.strip(),))
        similarities = {
            passage.id: fsum(x * y for x, y in zip(vector, query_vector, strict=True))
            for passage, vector in zip(passages, self._release_vectors[release], strict=True)
        }
        semantic_order = sorted(
            (passage_id for passage_id, cosine in similarities.items() if cosine >= MIN_COSINE_SIMILARITY),
            key=lambda passage_id: (-similarities[passage_id], passage_id),
        )
        scores: dict[str, float] = {}
        lexical_terms = {match.passage.id: match.matched_terms for match in lexical.matches}
        for ranking in (lexical_terms, semantic_order):
            for rank, passage_id in enumerate(ranking, start=1):
                scores[passage_id] = scores.get(passage_id, 0.0) + 1 / (RRF_OFFSET + rank)

        by_id = {passage.id: passage for passage in passages}
        ordered = sorted(scores, key=lambda passage_id: (-scores[passage_id], -similarities[passage_id], passage_id))
        matches = tuple(
            GuidanceMatch(
                passage=by_id[passage_id],
                score=scores[passage_id],
                matched_terms=lexical_terms.get(passage_id, ()),
                cosine_similarity=similarities[passage_id],
            )
            for passage_id in ordered[:MAX_MATCHES]
        )
        return GuidanceResult(
            corpus_version=self._corpus.version, release=release,
            reason="matched" if matches else "insufficient_relevance", matches=matches,
        )
