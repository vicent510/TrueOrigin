import unittest

from trueorigin_core.scoring import ConfidenceScorer
from trueorigin_core.utils import Evidence, EvidenceType, OriginCandidate, CONTRADICTS, NEUTRAL


def ev(source, etype, polarity=1, raw=None, finding=None):
    return Evidence(source, finding or f"{source} {etype.value} {polarity}", etype, raw_data=raw, polarity=polarity)


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.scorer = ConfidenceScorer()

    def test_contradicting_evidence_lowers_score(self):
        base = OriginCandidate("198.51.100.1", 0.4, evidence=[ev("DNS Discovery", EvidenceType.STRONG)])
        neg = OriginCandidate("198.51.100.2", 0.4, evidence=[
            ev("DNS Discovery", EvidenceType.STRONG),
            ev("Proxy Detection", EvidenceType.STRONG, CONTRADICTS),
        ])
        a, b = self.scorer.score_candidates([base, neg])
        self.assertEqual(a.ip, "198.51.100.1")
        self.assertGreater(a.final_score, b.final_score)

    def test_neutral_evidence_does_not_change_score(self):
        c1 = OriginCandidate("198.51.100.1", 0.4)
        c2 = OriginCandidate("198.51.100.1", 0.4, evidence=[ev("Port Scanner", EvidenceType.CONFIRMED, NEUTRAL)])
        self.assertAlmostEqual(self.scorer.score_candidates([c1])[0].final_score,
                               self.scorer.score_candidates([c2])[0].final_score)

    def test_category_cap_limits_repetition(self):
        many = [ev("DNS Discovery", EvidenceType.STRONG, finding=f"sub{i}") for i in range(30)]
        s = self.scorer.score_candidates([OriginCandidate("198.51.100.1", 0.4, evidence=many)])[0]
        self.assertLess(s.final_score, 0.75)

    def test_cdn_edge_is_capped(self):
        c = OriginCandidate("104.16.0.1", 0.6, is_cdn_edge=True, provider_hint="cloudflare", evidence=[
            ev("Origin Validation", EvidenceType.CONFIRMED, raw={"vhost_routing": True}),
        ])
        s = self.scorer.score_candidates([c])[0]
        self.assertLessEqual(s.final_score, ConfidenceScorer.EDGE_CAP)
        self.assertIn("CDN edge", s.verdict)

    def test_validated_vhost_is_confirmed(self):
        c = OriginCandidate("198.51.100.1", 0.38, evidence=[
            ev("Origin Validation", EvidenceType.CONFIRMED, raw={"vhost_routing": True}),
        ])
        s = self.scorer.score_candidates([c])[0]
        self.assertGreaterEqual(s.final_score, 0.9)
        self.assertEqual(s.verdict, "Confirmed origin")
        self.assertEqual(s.confidence_level, "high")


if __name__ == "__main__":
    unittest.main()
