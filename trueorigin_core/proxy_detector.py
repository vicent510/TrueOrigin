# Proxy and CDN detection module
# Identifies CDN/WAF providers via weighted header, cookie, certificate and
# IP-range signatures. Generic reverse-proxy software (nginx, HAProxy...) is
# reported as a hint only: origins run it too, so it never forces "proxied".

import re
import concurrent.futures
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field

from .utils import (
    Evidence, EvidenceType, PortInfo, cdn_provider_for_ip, NEUTRAL, CONTRADICTS, SUPPORTS,
)
from .fingerprint import Fingerprinter, HTTPFingerprint, TLSInfo


@dataclass
class ProxyDetectionResult:
    port: int
    is_proxied: bool
    confidence: float
    provider: Optional[str] = None
    provider_confidence: float = 0.0
    proxy_software: Optional[str] = None
    signals: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    http_fingerprint: Optional[HTTPFingerprint] = None
    tls_info: Optional[TLSInfo] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "port": self.port,
            "is_proxied": self.is_proxied,
            "confidence": round(self.confidence, 3),
            "provider": self.provider,
            "provider_confidence": round(self.provider_confidence, 3),
            "proxy_software": self.proxy_software,
            "signals": self.signals,
            "http": self.http_fingerprint.to_dict() if self.http_fingerprint and self.http_fingerprint.status_code else None,
            "tls": self.tls_info.to_dict() if self.tls_info and self.tls_info.has_tls else None,
        }


# (header regex, value regex, weight). Weight 1.0 = unique to the provider.
HeaderSig = Tuple[str, str, float]


class ProxyDetector:
    # Detects CDN/proxy presence using headers, cookies, certs and IP ranges.

    PROVIDER_HEADERS: Dict[str, List[HeaderSig]] = {
        'cloudflare': [
            (r'^cf-ray$', r'.', 1.0),
            (r'^cf-cache-status$', r'.', 0.9),
            (r'^cf-mitigated$', r'.', 1.0),
            (r'^server$', r'^cloudflare', 1.0),
        ],
        'akamai': [
            (r'^x-akamai-.*', r'.', 1.0),
            (r'^akamai-grn$', r'.', 1.0),
            (r'^server$', r'akamaighost|akamainetstorage', 1.0),
            (r'^x-cache$', r'tcp_\w+.*akamai|akamai', 0.8),
        ],
        'fastly': [
            (r'^x-fastly-request-id$', r'.', 1.0),
            (r'^fastly-debug-digest$', r'.', 1.0),
            (r'^x-served-by$', r'^cache-[a-z]{3}', 0.8),
            (r'^x-timer$', r'^S\d+\.\d+,VS\d', 0.6),
            (r'^server$', r'fastly', 0.9),
        ],
        'cloudfront': [
            (r'^x-amz-cf-id$', r'.', 1.0),
            (r'^x-amz-cf-pop$', r'.', 1.0),
            (r'^via$', r'cloudfront', 1.0),
            (r'^x-cache$', r'cloudfront', 0.9),
            (r'^server$', r'^cloudfront$', 1.0),
        ],
        'aws_elb': [
            (r'^server$', r'^awselb', 1.0),
        ],
        'google_cloud': [
            (r'^via$', r'1\.1 google', 0.9),
            (r'^server$', r'^(gws|gse|google frontend)$', 0.7),
        ],
        'azure_frontdoor': [
            (r'^x-azure-ref$', r'.', 1.0),
            (r'^x-msedge-ref$', r'.', 1.0),
            (r'^x-fd-healthprobe$', r'.', 1.0),
        ],
        'sucuri': [
            (r'^x-sucuri-id$', r'.', 1.0),
            (r'^x-sucuri-cache$', r'.', 1.0),
            (r'^server$', r'^sucuri', 1.0),
        ],
        'imperva': [
            (r'^x-iinfo$', r'.', 1.0),
            (r'^x-cdn$', r'incapsula|imperva', 1.0),
        ],
        'stackpath': [
            (r'^x-hw$', r'.', 0.9),
            (r'^server$', r'netdna|stackpath|maxcdn', 1.0),
        ],
        'ddos-guard': [
            (r'^server$', r'^ddos-guard', 1.0),
        ],
        'bunnycdn': [
            (r'^server$', r'^bunnycdn', 1.0),
            (r'^cdn-pullzone$', r'.', 1.0),
        ],
        'vercel': [
            (r'^x-vercel-id$', r'.', 1.0),
            (r'^server$', r'^vercel', 1.0),
        ],
        'netlify': [
            (r'^x-nf-request-id$', r'.', 1.0),
            (r'^server$', r'^netlify', 1.0),
        ],
        'edgecast': [
            (r'^server$', r'^(ecs|ecacc|ecd) ', 1.0),
        ],
    }

    PROVIDER_COOKIES: Dict[str, List[str]] = {
        'cloudflare': ['__cf_bm', '__cfduid', 'cf_clearance', '__cflb', '__cfruid'],
        'imperva': ['incap_ses_', 'visid_incap_', 'nlbi_'],
        'akamai': ['ak_bmsc', 'bm_sv', 'bm_sz', '_abck'],
        'aws_elb': ['awsalb', 'awsalbcors', 'awselb'],
        'sucuri': ['sucuri_cloudproxy'],
        'ddos-guard': ['__ddg1', '__ddg2', '__ddgid'],
    }

    # Certificate markers that are specific to a CDN (generic public CAs such
    # as DigiCert, Sectigo or Let's Encrypt are deliberately NOT here).
    CERT_MARKERS: Dict[str, List[str]] = {
        'cloudflare': ['cloudflare, inc', 'cloudflaressl.com', 'cloudflare inc ecc', 'cloudflare origin'],
        'imperva': ['incapsula', 'imperva'],
        'sucuri': ['sucuri'],
        'fastly': ['fastly'],
    }

    PROXY_SOFTWARE = ['nginx', 'varnish', 'haproxy', 'squid', 'traefik', 'envoy', 'caddy', 'openresty', 'tengine']

    GENERIC_PROXY_HEADERS = [r'^via$', r'^x-cache$', r'^x-cache-hits?$', r'^x-varnish$', r'^age$', r'^x-proxy-.*', r'^x-edge-.*']

    PROXIED_THRESHOLD = 0.5

    HTTPS_PORTS = {443, 8443, 9443, 4443, 10443, 7443, 2053, 2083, 2087, 2096}

    def __init__(self, timeout: float = 5.0, threads: int = 8):
        self.timeout = timeout
        self.threads = max(1, threads)
        self.fingerprinter = Fingerprinter(timeout=timeout)

    def detect(
        self,
        host: str,
        port: int,
        use_https: Optional[bool] = None,
        host_header: Optional[str] = None,
    ) -> ProxyDetectionResult:
        result = ProxyDetectionResult(port=port, is_proxied=False, confidence=0.0)
        if use_https is None:
            use_https = port in self.HTTPS_PORTS

        http_fp = self.fingerprinter.get_http_fingerprint(
            host, port, use_https=use_https, host_header=host_header, sni=host_header)
        if http_fp.status_code is None and not use_https and port not in (80, 8080, 8000, 8008, 8888):
            # Maybe it is TLS on an unusual port
            alt = self.fingerprinter.get_http_fingerprint(
                host, port, use_https=True, host_header=host_header, sni=host_header)
            if alt.status_code is not None:
                http_fp, use_https = alt, True
        result.http_fingerprint = http_fp
        result.evidence.extend(http_fp.evidence)

        if use_https:
            tls_info = self.fingerprinter.get_tls_info(host, port, sni=host_header)
            result.tls_info = tls_info
            result.evidence.extend(tls_info.evidence)

        scores: Dict[str, float] = {}
        self._match_headers(http_fp.headers, scores, result)
        self._match_cookies(http_fp.cookies, scores, result)
        if result.tls_info and result.tls_info.has_tls:
            self._match_certificate(result.tls_info, scores, result)

        range_provider = cdn_provider_for_ip(host)
        if range_provider:
            scores[range_provider] = scores.get(range_provider, 0.0) + 1.0
            result.signals.append(f"ip-range:{range_provider}")

        generic = self._generic_proxy_score(http_fp.headers, result)

        if scores:
            provider, raw = max(scores.items(), key=lambda kv: kv[1])
            result.provider = provider
            result.provider_confidence = min(1.0, raw)

        result.confidence = min(1.0, max(result.provider_confidence, 0.0) * 0.85 + generic * 0.15
                                if result.provider else generic)
        result.is_proxied = result.provider_confidence >= 0.6 or result.confidence >= self.PROXIED_THRESHOLD

        if result.is_proxied:
            label = f" by {result.provider}" if result.provider else ""
            result.evidence.append(Evidence(
                source="Proxy Detection",
                finding=(f"Port {port} is fronted{label} (confidence {result.confidence:.0%}; "
                         f"signals: {', '.join(result.signals[:6]) or 'generic'})"),
                evidence_type=EvidenceType.STRONG if result.confidence >= 0.7 else EvidenceType.MODERATE,
                raw_data={"port": port, "provider": result.provider, "signals": result.signals},
                polarity=CONTRADICTS,
            ))
        elif http_fp.status_code is not None:
            software = f" ({result.proxy_software} detected, which origins also run)" if result.proxy_software else ""
            result.evidence.append(Evidence(
                source="Proxy Detection",
                finding=f"Port {port} shows no CDN/WAF signature{software}",
                evidence_type=EvidenceType.MODERATE,
                raw_data={"port": port, "signals": result.signals},
                polarity=SUPPORTS,
            ))
        return result

    def _match_headers(self, headers: Dict[str, str], scores: Dict[str, float], result: ProxyDetectionResult) -> None:
        for provider, sigs in self.PROVIDER_HEADERS.items():
            for header_re, value_re, weight in sigs:
                for name, value in headers.items():
                    if re.match(header_re, name, re.IGNORECASE) and re.search(value_re, value or "", re.IGNORECASE):
                        scores[provider] = scores.get(provider, 0.0) + weight
                        result.signals.append(f"header:{name}")
                        result.evidence.append(Evidence(
                            source=f"Provider Signature: {provider}",
                            finding=f"Port {result.port}: header {name}: {value[:60]}",
                            evidence_type=EvidenceType.STRONG if weight >= 0.9 else EvidenceType.MODERATE,
                            raw_data={name: value[:200]},
                            polarity=CONTRADICTS,
                        ))
                        break

    def _match_cookies(self, cookies: List[str], scores: Dict[str, float], result: ProxyDetectionResult) -> None:
        names = [c.split("=", 1)[0].strip().lower() for c in cookies]
        for provider, prefixes in self.PROVIDER_COOKIES.items():
            hit = next((n for n in names if any(n.startswith(p) for p in prefixes)), None)
            if hit:
                scores[provider] = scores.get(provider, 0.0) + 0.8
                result.signals.append(f"cookie:{hit}")
                result.evidence.append(Evidence(
                    source=f"Provider Signature: {provider}",
                    finding=f"Port {result.port}: cookie {hit} is set by {provider}",
                    evidence_type=EvidenceType.STRONG, polarity=CONTRADICTS,
                ))

    def _match_certificate(self, tls: TLSInfo, scores: Dict[str, float], result: ProxyDetectionResult) -> None:
        hay = " ".join([tls.issuer or "", tls.subject or ""] + tls.san_domains[:200]).lower()
        for provider, markers in self.CERT_MARKERS.items():
            if any(m in hay for m in markers):
                scores[provider] = scores.get(provider, 0.0) + 0.6
                result.signals.append(f"cert:{provider}")
                result.evidence.append(Evidence(
                    source=f"Provider Signature: {provider}",
                    finding=f"Port {result.port}: certificate issuer/SAN references {provider}",
                    evidence_type=EvidenceType.MODERATE, polarity=CONTRADICTS,
                ))
        if len(tls.san_domains) > 40:
            result.signals.append(f"cert:shared-{len(tls.san_domains)}-sans")
            result.evidence.append(Evidence(
                source="TLS Analysis",
                finding=f"Port {result.port}: certificate covers {len(tls.san_domains)} names (shared edge certificate)",
                evidence_type=EvidenceType.MODERATE, polarity=CONTRADICTS,
            ))

    def _generic_proxy_score(self, headers: Dict[str, str], result: ProxyDetectionResult) -> float:
        score = 0.0
        for pattern in self.GENERIC_PROXY_HEADERS:
            for name in headers:
                if re.match(pattern, name, re.IGNORECASE):
                    score += 0.2
                    result.signals.append(f"generic:{name}")
                    break
        server = headers.get("server", "").lower()
        for sw in self.PROXY_SOFTWARE:
            if sw in server:
                result.proxy_software = sw
                result.evidence.append(Evidence(
                    source="Server Header",
                    finding=f"Port {result.port}: reverse-proxy capable software '{headers.get('server')}' (not proof of a CDN)",
                    evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
                ))
                break
        return min(score, 0.6)

    def detect_all_ports(self, host: str, ports: List[PortInfo], host_header: Optional[str] = None) -> Dict[int, ProxyDetectionResult]:
        results: Dict[int, ProxyDetectionResult] = {}

        def run(port_info: PortInfo) -> Tuple[PortInfo, ProxyDetectionResult]:
            use_https = port_info.port in self.HTTPS_PORTS or 'HTTPS' in (port_info.service or '')
            return port_info, self.detect(host, port_info.port, use_https=use_https, host_header=host_header)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as pool:
            for port_info, result in pool.map(run, ports):
                results[port_info.port] = result
                port_info.is_proxied = result.is_proxied
                port_info.proxy_provider = result.provider
                port_info.evidence.extend(result.evidence)
        return dict(sorted(results.items()))

    def get_non_proxied_ports(self, detection_results: Dict[int, ProxyDetectionResult]) -> List[int]:
        return [port for port, r in detection_results.items() if not r.is_proxied]

    def get_proxied_ports(self, detection_results: Dict[int, ProxyDetectionResult]) -> List[Tuple[int, str, float]]:
        return [(port, r.provider or "unknown", r.confidence) for port, r in detection_results.items() if r.is_proxied]
