import unittest

from trueorigin_core.utils import (
    text_mentions_ip, extract_ip_from_text, normalize_target, cdn_provider_for_ip,
    is_private_ip, classify_edge_provider, merge_evidence, Evidence, EvidenceType,
)


class TestIPMatching(unittest.TestCase):
    def test_exact_match(self):
        self.assertTrue(text_mentions_ip("origin is 1.2.3.4 here", "1.2.3.4"))
        self.assertTrue(text_mentions_ip("[\"1.2.3.4\"]", "1.2.3.4"))
        self.assertTrue(text_mentions_ip("ends with 1.2.3.4.", "1.2.3.4"))

    def test_no_partial_match(self):
        self.assertFalse(text_mentions_ip("1.2.3.45", "1.2.3.4"))
        self.assertFalse(text_mentions_ip("11.2.3.4", "1.2.3.4"))
        self.assertFalse(text_mentions_ip("1.2.3.4.5", "1.2.3.4"))

    def test_extract(self):
        self.assertEqual(extract_ip_from_text("a 10.0.0.1, 203.0.113.9 and 999.1.1.1"), ["10.0.0.1", "203.0.113.9"])


class TestTargets(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_target("https://Example.COM:8443/path?q=1"), "example.com")
        self.assertEqual(normalize_target("example.com."), "example.com")
        self.assertEqual(normalize_target("[2001:db8::1]:443"), "2001:db8::1")
        self.assertEqual(normalize_target("2001:db8::1"), "2001:db8::1")
        self.assertEqual(normalize_target("1.2.3.4:80"), "1.2.3.4")


class TestCDNClassification(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(cdn_provider_for_ip("104.16.1.1"), "cloudflare")
        self.assertEqual(cdn_provider_for_ip("151.101.1.1"), "fastly")
        self.assertIsNone(cdn_provider_for_ip("8.8.4.4"))
        self.assertIsNone(cdn_provider_for_ip("not-an-ip"))

    def test_keywords(self):
        self.assertEqual(classify_edge_provider("AS13335", "CLOUDFLARENET"), (True, "cloudflare"))
        self.assertEqual(classify_edge_provider("AS24940", "HETZNER-AS"), (False, None))

    def test_private(self):
        self.assertTrue(is_private_ip("10.1.2.3"))
        self.assertTrue(is_private_ip("100.64.0.1"))  # CGNAT
        self.assertFalse(is_private_ip("1.1.1.1"))


class TestEvidence(unittest.TestCase):
    def test_merge_dedupes(self):
        a = Evidence("s", "f", EvidenceType.WEAK)
        b = Evidence("s", "f", EvidenceType.WEAK)
        c = Evidence("s", "g", EvidenceType.WEAK)
        self.assertEqual(len(merge_evidence([a], [b, c])), 2)

    def test_to_dict_serializes_raw(self):
        d = Evidence("s", "f", EvidenceType.STRONG, raw_data={"ips": ("1.1.1.1",), "n": 0}).to_dict()
        self.assertEqual(d["raw_data"], {"ips": ["1.1.1.1"], "n": 0})
        self.assertEqual(d["polarity"], "supports")


if __name__ == "__main__":
    unittest.main()
