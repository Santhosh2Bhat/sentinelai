import unittest
from unittest.mock import Mock

from sentinelai.guidance import load_corpus, search_guidance
from sentinelai.hybrid_guidance import HybridGuidance
from sentinelai.records import InputError


class GuidanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = load_corpus()

    def test_branch_a_gets_cited_inspection_guidance(self):
        query = "Why did the Snort rule say Would Block after a Prevention rollout?"
        result = search_guidance(self.corpus, "7.7", query)

        self.assertEqual(result.reason, "matched")
        self.assertEqual(result.matches[0].passage.id, "fmc-77-inspection-mode")
        self.assertEqual(result.matches[0].passage.source_url.host, "www.cisco.com")
        self.assertIn("block", result.matches[0].matched_terms)

    def test_release_filter_precedes_ranking_and_rejects_missing_coverage(self):
        query = "Which DeviceUUID and connection counter identify the intrusion's connection?"
        for release, passage in (("7.1", "fmc-71-connection-identity"), ("7.7", "fmc-77-connection-identity")):
            with self.subTest(release=release):
                result = search_guidance(self.corpus, release, query)
                self.assertEqual(result.matches[0].passage.id, passage)
                self.assertTrue(all(match.passage.release == release for match in result.matches))

        missing = search_guidance(self.corpus, "7.6", query)
        self.assertEqual(missing.reason, "unsupported_release")
        self.assertEqual(missing.matches, ())

    def test_generic_query_without_a_topic_specific_match_abstains(self):
        for release, query in (
            ("7.7", "connection event"),
            ("7.1", "FMC 7.1 management interface"),
            ("7.1", "Please review this connection in FMC 7.1."),
            ("7.1", "Interpret the FMC 7.1 result."),
        ):
            with self.subTest(release=release, query=query):
                result = search_guidance(self.corpus, release, query)

                self.assertEqual(result.reason, "insufficient_overlap")
                self.assertEqual(result.matches, ())

    def test_final_connection_question_retrieves_logging_and_correlation_topics(self):
        query = "Can I use one intrusion and connection record to verify the session's final disposition?"
        for release in ("7.1", "7.7"):
            with self.subTest(release=release):
                result = search_guidance(self.corpus, release, query)
                prefix = f"fmc-{release.replace('.', '')}-connection"

                self.assertEqual({match.passage.id for match in result.matches}, {
                    f"{prefix}-end", f"{prefix}-identity",
                })

    def test_invalid_query_and_release_are_rejected(self):
        for release, query in (("7.7", " "), ("7.7", "x" * 513), ("latest", "Snort would block")):
            with self.subTest(release=release, query_length=len(query)), self.assertRaises(InputError):
                search_guidance(self.corpus, release, query)


class HybridGuidanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = load_corpus()

    def test_semantic_hit_preserves_cited_passage_and_release(self):
        query = "Did monitor-only operation leave the session undisturbed?"

        def encode(texts):
            return tuple(
                (1.0, 0.0) if any(token in text.lower() for token in (
                    "monitor-only operation", "snort 3 inspection mode and would block", "would have dropped",
                )) else (0.0, 1.0)
                for text in texts
            )

        search = HybridGuidance(self.corpus, encode)
        baseline = search_guidance(self.corpus, "7.7", query)
        result = search.search("7.7", query)

        expected = next(passage for passage in self.corpus.passages if passage.id == "fmc-77-inspection-mode")
        self.assertEqual(baseline.reason, "insufficient_overlap")
        self.assertEqual(result.reason, "matched")
        self.assertEqual(tuple(match.passage for match in result.matches), (expected,))
        self.assertEqual(result.matches[0].matched_terms, ())
        self.assertEqual(result.matches[0].passage.source_url.host, "www.cisco.com")

    def test_unsupported_release_skips_encoder(self):
        encode = Mock(side_effect=AssertionError("Unsupported release must not use the encoder"))
        search = HybridGuidance(self.corpus, encode)

        result = search.search("7.6", "Snort inspection mode")

        self.assertEqual(result.reason, "unsupported_release")
        self.assertEqual(result.matches, ())
        encode.assert_not_called()

    def test_no_lexical_match_and_unrelated_vectors_abstain(self):
        query = "glockenspiel octopus"

        def encode(texts):
            return tuple((0.0, 1.0) if query in text else (1.0, 0.0) for text in texts)

        result = HybridGuidance(self.corpus, encode).search("7.7", query)

        self.assertEqual(result.reason, "insufficient_relevance")
        self.assertEqual(result.matches, ())

    def test_rank_fusion_promotes_joint_hit_and_reuses_release_embeddings(self):
        query = "Snort Detection Prevention Inline Result Would Block"
        title = "Snort 3 inspection mode and Would Block"

        def encode(texts):
            return tuple((0.96, 0.28) if title in text else (1.0, 0.0) for text in texts)

        encoder = Mock(side_effect=encode)
        search = HybridGuidance(self.corpus, encoder)

        first = search.search("7.7", query)
        second = search.search("7.7", query)

        self.assertEqual(first.matches[0].passage.id, "fmc-77-inspection-mode")
        self.assertLess(first.matches[0].cosine_similarity, first.matches[1].cosine_similarity)
        self.assertEqual(first, second)
        encoded_texts = [text for call in encoder.call_args_list for text in call.args[0]]
        self.assertEqual(sum(title in text for text in encoded_texts), 1)
