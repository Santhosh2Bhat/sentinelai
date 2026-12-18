import unittest
from dataclasses import replace

from sentinelai.cases import load_cases
from sentinelai.policy import PolicyStatus, check_policy
from sentinelai.records import InputError
from sentinelai.triage import TRIAGE_CHECK_TEXT, ConnectionResult, SnortResult, investigate


class PolicyCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = load_cases()

    def report(self, case_id):
        case = self.cases[case_id]
        return investigate(case.evidence(), case.alert_id)

    def test_packet_drop_and_allowed_connection_can_both_match(self):
        check = check_policy(self.report("ftd-drop"), expected_snort=SnortResult.DROP,
                             expected_connection=ConnectionResult.ALLOWED)

        self.assertEqual(check.status, PolicyStatus.PASS)
        self.assertEqual([item.evidence_ids for item in check.comparisons], [("r001",), ("r002",)])

    def test_would_drop_differs_from_an_expected_drop(self):
        check = check_policy(self.report("ftd-would-drop"), expected_snort=SnortResult.DROP,
                             expected_connection=ConnectionResult.BLOCKED)

        self.assertEqual(check.status, PolicyStatus.MISMATCH)
        self.assertEqual([item.observed for item in check.comparisons], ["would_drop", "allowed"])

    def test_alert_with_an_enforcement_expectation_recommends_checking_the_rule(self):
        case = self.cases["ftd-drop"]
        intrusion, *related = case.evidence()
        alert = replace(intrusion, record=intrusion.record.model_copy(update={"inline_result": "Alert"}))
        records = (alert, *related)
        baseline = investigate(records, case.alert_id)
        match = investigate(records, case.alert_id, expected_snort=SnortResult.ALERT_ONLY)
        self.assertEqual(baseline.next_check, TRIAGE_CHECK_TEXT["review_cited_records"])
        self.assertEqual(match, baseline)

        for expected in (SnortResult.BLOCK, SnortResult.DROP, SnortResult.REJECT):
            with self.subTest(expected=expected):
                report = investigate(records, case.alert_id, expected_snort=expected)
                check = check_policy(report, expected_snort=expected)
                self.assertEqual(report.next_check, TRIAGE_CHECK_TEXT["verify_rule_action"])
                self.assertEqual(report.model_dump(exclude={"next_check"}), baseline.model_dump(exclude={"next_check"}))
                self.assertEqual(check.status, PolicyStatus.MISMATCH)
                self.assertEqual(check.comparisons[0].evidence_ids, (case.alert_id,))

        no_end = investigate((alert,), case.alert_id, expected_snort=SnortResult.BLOCK)
        self.assertEqual(no_end.next_check, TRIAGE_CHECK_TEXT["look_for_connection_end"])

    def test_missing_or_conflicting_end_action_is_inconclusive(self):
        for case, citations in (
            ("ftd-alert-only", ("r002",)),
            ("ftd-different-device", ()),
            ("ftd-conflicting-end", ("r002", "r003")),
            ("ftd-missing-end-action", ("r002",)),
        ):
            with self.subTest(case=case):
                check = check_policy(self.report(case), expected_connection=ConnectionResult.ALLOWED)

                self.assertEqual(check.status, PolicyStatus.INCONCLUSIVE)
                self.assertEqual(check.comparisons[0].evidence_ids, citations)

    def test_unknown_snort_result_keeps_a_partially_matched_check_inconclusive(self):
        check = check_policy(self.report("ftd-unsupported-inline-result"), expected_snort=SnortResult.DROP,
                             expected_connection=ConnectionResult.ALLOWED)

        self.assertEqual(check.status, PolicyStatus.INCONCLUSIVE)
        self.assertEqual([item.status for item in check.comparisons], [PolicyStatus.INCONCLUSIVE, PolicyStatus.PASS])

    def test_observed_mismatch_is_reported_with_an_inconclusive_comparison(self):
        check = check_policy(self.report("ftd-no-connection"), expected_snort=SnortResult.BLOCK,
                             expected_connection=ConnectionResult.BLOCKED)

        self.assertEqual(check.status, PolicyStatus.MISMATCH)
        self.assertEqual([item.status for item in check.comparisons], [PolicyStatus.MISMATCH, PolicyStatus.INCONCLUSIVE])

    def test_unsupported_expectations_are_rejected(self):
        report = self.report("ftd-block")
        for expectations in ({}, {"expected_snort": SnortResult.UNKNOWN},
                             {"expected_connection": ConnectionResult.NEEDS_REVIEW}):
            with self.subTest(expectations=expectations), self.assertRaises(InputError):
                check_policy(report, **expectations)
