import gzip
import unittest

from trueorigin_core.fingerprint import parse_http_response, hostname_matches, http_request
from trueorigin_core.proxy_detector import ProxyDetector
from trueorigin_core.inference import InferenceEngine, content_similarity
from tests.helpers import LocalHTTPServer, page


class TestHTTPParsing(unittest.TestCase):
    def test_chunked_gzip(self):
        body = gzip.compress(b"<title>Hi</title>hello world")
        chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n"
               b"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n" + chunked)
        status, headers, raw_headers, decoded = parse_http_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(decoded, b"<title>Hi</title>hello world")
        self.assertEqual([v for k, v in raw_headers if k == "set-cookie"], ["a=1", "b=2"])

    def test_hostname_matching(self):
        self.assertTrue(hostname_matches("www.example.com", ["*.example.com"]))
        self.assertFalse(hostname_matches("a.b.example.com", ["*.example.com"]))
        self.assertTrue(hostname_matches("example.com", ["EXAMPLE.com."]))


class TestProxyDetection(unittest.TestCase):
    def _detect(self, headers):
        with LocalHTTPServer(lambda host: (200, headers, page("Site"))) as srv:
            return ProxyDetector(timeout=3).detect("127.0.0.1", srv.port, use_https=False, host_header="example.test")

    def test_cloudflare_headers_mark_proxied(self):
        r = self._detect({"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f-MAD", "CF-Cache-Status": "DYNAMIC"})
        self.assertTrue(r.is_proxied)
        self.assertEqual(r.provider, "cloudflare")

    def test_error_responses_still_fingerprinted(self):
        with LocalHTTPServer(lambda host: (403, {"Server": "cloudflare", "CF-RAY": "x-MAD"}, b"denied")) as srv:
            r = ProxyDetector(timeout=3).detect("127.0.0.1", srv.port, use_https=False)
        self.assertEqual(r.http_fingerprint.status_code, 403)
        self.assertTrue(r.is_proxied)

    def test_plain_nginx_is_not_a_cdn(self):
        r = self._detect({"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2"})
        self.assertFalse(r.is_proxied)
        self.assertEqual(r.proxy_software, "nginx")

    def test_header_leak_detected(self):
        r = self._detect({"Server": "Apache", "X-Backend-Server": "45.77.10.20"})
        leaks = [e for e in r.evidence if e.source.startswith("HTTP Header Leak")]
        self.assertEqual(len(leaks), 1)
        self.assertIn("45.77.10.20", leaks[0].finding)


class TestOriginValidation(unittest.TestCase):
    SITE = page("ACME Store", seed="acme")
    DEFAULT = page("Welcome to nginx", words=30, seed="default")

    def test_similarity(self):
        self.assertEqual(content_similarity(self.SITE, self.SITE), 1.0)
        self.assertLess(content_similarity(self.SITE, self.DEFAULT), 0.4)
        noisy = self.SITE.replace(b"</body>", b"<script>var t=1712345678901;</script></body>")
        self.assertGreater(content_similarity(self.SITE, noisy), 0.95)

    def test_vhost_origin_confirmed(self):
        def responder(host):
            if host.startswith("shop.example.test"):
                return 200, {"Server": "nginx"}, self.SITE
            return 200, {"Server": "nginx"}, self.DEFAULT

        with LocalHTTPServer(responder) as srv:
            engine = InferenceEngine(timeout=3)
            baseline = http_request("127.0.0.1", srv.port, False, host_header="shop.example.test", timeout=3)
            rec = engine._validate("shop.example.test", "127.0.0.1", srv.port, False, {(srv.port, False): baseline})
        self.assertEqual(rec.level, "confirmed")
        self.assertTrue(rec.vhost_routing)

    def test_unrelated_server_rejected(self):
        with LocalHTTPServer(lambda host: (200, {}, self.DEFAULT)) as srv:
            engine = InferenceEngine(timeout=3)
            other = page("ACME Store", seed="acme")
            from trueorigin_core.fingerprint import HTTPResponse
            baseline = HTTPResponse(200, {}, [], other, 1.0)
            rec = engine._validate("shop.example.test", "127.0.0.1", srv.port, False, {(srv.port, False): baseline})
        self.assertEqual(rec.level, "no_match")


if __name__ == "__main__":
    unittest.main()
