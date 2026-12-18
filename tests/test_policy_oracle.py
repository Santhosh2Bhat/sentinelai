import unittest
from unittest.mock import patch

from sentinelai.adaptive_evaluation import audit_policy_answers, evaluate_policy, load_policy_suite


class UncalledModel:
    model_name = "provider-must-not-be-called"

    def chat(self, *args, **kwargs):
        raise AssertionError("Invalid evaluation labels must block provider requests")


class PolicyOracleTests(unittest.TestCase):
    def test_development_labels_are_reachable(self):
        dataset, answers, _ = load_policy_suite("dev")
        self.assertEqual(audit_policy_answers(dataset, answers), [])

    def test_wrong_scope_and_wrong_release_labels_block_before_inference(self):
        dataset, original, hashes = load_policy_suite("dev")
        answers = dict(original)
        identifier = dataset.cases[0].id
        answers[identifier] = answers[identifier].model_copy(update={
            "required_artifact_ids": ("p999",),
            "acceptable_guidance_ids": ("unavailable-release-passage",),
        })
        with patch("sentinelai.adaptive_evaluation.load_policy_suite", return_value=(dataset, answers, hashes)):
            report = evaluate_policy(UncalledModel())
        self.assertEqual(report["blocked_reason"], "invalid_evaluation_oracle")
        self.assertFalse(report["quality_passed"])
        self.assertIsNone(report["adaptive"])
        self.assertIsNone(report["fixed"])
        self.assertEqual({issue["reason"] for issue in report["oracle_issues"]}, {
            "unreachable_required_evidence", "invalid_release_guidance",
        })
        self.assertTrue(all(row["adaptive"] is None and row["fixed"] is None for row in report["cases"]))

    def test_first_holdout_oracle_defect_remains_visible_without_changing_labels(self):
        dataset, answers, hashes = load_policy_suite("holdout")
        self.assertEqual(audit_policy_answers(dataset, answers), [{
            "case_id": "c056", "reason": "unreachable_required_evidence", "artifact_ids": ["p001"],
        }])
        report = evaluate_policy(UncalledModel(), suite="holdout")
        self.assertEqual(report["blocked_reason"], "invalid_evaluation_oracle")
        self.assertFalse(report["quality_passed"])
        self.assertIsNone(report["adaptive"])
        self.assertEqual(load_policy_suite("holdout")[2], hashes)


if __name__ == "__main__":
    unittest.main()
