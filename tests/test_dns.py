import struct
import unittest

from trueorigin_core.dnsclient import build_query, parse_response, encode_name, TYPE_A, TYPE_MX, TYPE_TXT, TYPE_CNAME
from trueorigin_core.dns_analysis import DNSAnalyzer, DNSAnalysisResult


def _rr(name_ptr: bytes, rtype: int, rdata: bytes, ttl: int = 60) -> bytes:
    return name_ptr + struct.pack(">HHIH", rtype, 1, ttl, len(rdata)) + rdata


def make_response(name: str, qtype: int, answers) -> bytes:
    txid, query = build_query(name, qtype, txid=0x1234)
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    return header + query[12:] + b"".join(answers)


class TestDNSWire(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(encode_name("a.bc"), b"\x01a\x02bc\x00")

    def test_parse_a_and_cname_with_compression(self):
        ptr = b"\xc0\x0c"  # pointer to the question name
        cname_target = encode_name("edge.cdn.example.net")
        msg = make_response("www.example.com", TYPE_A, [
            _rr(ptr, TYPE_CNAME, cname_target),
            _rr(ptr, TYPE_A, bytes([203, 0, 113, 7])),
        ])
        resp = parse_response(msg)
        self.assertEqual(resp["id"], 0x1234)
        values = [(a["type"], a["value"]) for a in resp["answers"]]
        self.assertIn((TYPE_CNAME, "edge.cdn.example.net"), values)
        self.assertIn((TYPE_A, "203.0.113.7"), values)

    def test_parse_mx_and_txt(self):
        ptr = b"\xc0\x0c"
        mx = struct.pack(">H", 10) + encode_name("mail.example.com")
        txt_payload = b"v=spf1 ip4:203.0.113.5 -all"
        txt = bytes([len(txt_payload)]) + txt_payload
        resp = parse_response(make_response("example.com", TYPE_MX, [_rr(ptr, TYPE_MX, mx), _rr(ptr, TYPE_TXT, txt)]))
        values = {a["type"]: a["value"] for a in resp["answers"]}
        self.assertEqual(values[TYPE_MX], (10, "mail.example.com"))
        self.assertEqual(values[TYPE_TXT], "v=spf1 ip4:203.0.113.5 -all")


class TestDNSAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = DNSAnalyzer(timeout=1)

    def test_cdn_hostnames(self):
        self.assertEqual(self.analyzer.cdn_for_hostname("d111.cloudfront.net"), "cloudfront")
        self.assertEqual(self.analyzer.cdn_for_hostname("www.example.com.edgekey.net."), "akamai")
        self.assertIsNone(self.analyzer.cdn_for_hostname("origin.example.com"))

    def test_spf_single_hosts_become_candidates(self):
        r = DNSAnalysisResult(target="example.com", forward_ips=["104.16.0.1"])
        self.analyzer._parse_spf("example.com", "v=spf1 ip4:45.77.10.21 ip4:45.77.20.0/24 ip4:104.16.0.9 -all", r)
        self.assertIn("45.77.10.21", r.origin_candidates)
        self.assertIn("45.77.20.0/24", r.spf_networks)
        # Cloudflare IP must never become a candidate
        self.assertNotIn("104.16.0.9", r.origin_candidates)

    def test_forward_ip_not_candidate(self):
        r = DNSAnalysisResult(target="example.com", forward_ips=["198.51.100.1"])
        self.analyzer._consider_candidate("198.51.100.1", "subdomain dev.example.com", r)
        self.analyzer._consider_candidate("10.0.0.5", "subdomain internal.example.com", r)
        self.assertEqual(r.origin_candidates, [])


if __name__ == "__main__":
    unittest.main()
