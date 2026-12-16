# Cross-port correlation module
# Decides whether the resolved IP itself is an edge or the origin, and turns
# per-port leaks (headers, certificate IP SANs) into origin candidates.

from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field

from .utils import (
    Evidence, EvidenceType, PortInfo, OriginCandidate, cdn_provider_for_ip,
    is_private_ip, NEUTRAL, CONTRADICTS,
)
from .proxy_detector import ProxyDetectionResult


@dataclass
class CorrelationResult:
    target_ip: str
    total_ports_analyzed: int
    proxied_ports: List[int] = field(default_factory=list)
    non_proxied_ports: List[int] = field(default_factory=list)
    providers: Dict[str, List[int]] = field(default_factory=dict)
    target_verdict: str = "unknown"   # "edge", "origin", "mixed", "unknown"
    inconsistencies: List[str] = field(default_factory=list)
    origin_candidates: List[OriginCandidate] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    confidence_score: float = 0.0


class CrossPortCorrelator:
    WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888, 81, 2052, 2053, 2082, 2083,
                 2086, 2087, 2095, 2096, 4443, 9443, 10443}
    # Services that a reverse-proxy CDN never exposes on its edge IPs
    DIRECT_SERVICE_PORTS = {21, 22, 23, 25, 110, 143, 445, 465, 587, 993, 995, 1433, 1521,
                            3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}

    def correlate(
        self,
        target_ip: str,
        port_infos: List[PortInfo],
        proxy_results: Dict[int, ProxyDetectionResult],
        domain_behind_cdn: Optional[str] = None,
    ) -> CorrelationResult:
        result = CorrelationResult(target_ip=target_ip, total_ports_analyzed=len(port_infos))

        for port, det in proxy_results.items():
            (result.proxied_ports if det.is_proxied else result.non_proxied_ports).append(port)
            if det.is_proxied and det.provider:
                result.providers.setdefault(det.provider, []).append(port)

        self._target_verdict(result, port_infos, proxy_results, domain_behind_cdn)
        self._collect_leaks(result, proxy_results)
        self._detect_inconsistencies(result, proxy_results)
        return result

    def _target_verdict(
        self,
        result: CorrelationResult,
        port_infos: List[PortInfo],
        proxy_results: Dict[int, ProxyDetectionResult],
        domain_behind_cdn: Optional[str],
    ) -> None:
        ip = result.target_ip
        range_provider = cdn_provider_for_ip(ip)
        open_ports = {p.port for p in port_infos}
        direct_services = sorted(open_ports & self.DIRECT_SERVICE_PORTS)
        strong_cdn = sorted({d.provider for d in proxy_results.values()
                             if d.is_proxied and d.provider and d.provider_confidence >= 0.8})

        if range_provider:
            result.target_verdict = "edge"
            result.evidence.append(Evidence(
                source="Target Assessment",
                finding=f"Resolved IP {ip} is a {range_provider} edge node; the origin is hidden behind it",
                evidence_type=EvidenceType.CONFIRMED, polarity=CONTRADICTS,
            ))
            return

        if strong_cdn and direct_services:
            # A CDN edge would never expose SSH/DB/mail; the IP is probably the
            # origin with a CDN-like front only on web ports (or a self-run proxy).
            result.target_verdict = "mixed"
            msg = (f"Web ports show {', '.join(strong_cdn)} signatures but non-web services "
                   f"{direct_services} are open on {ip}: CDN edges never expose these, so this IP "
                   f"is likely the origin (or a self-hosted proxy)")
            result.inconsistencies.append(msg)
            ev = Evidence(source="Target Assessment", finding=msg, evidence_type=EvidenceType.STRONG)
            result.evidence.append(ev)
            cand = OriginCandidate(ip=ip, confidence_score=0.55, source_ports=direct_services,
                                   reasoning="Resolved IP exposes direct services alongside a CDN-looking web front")
            cand.evidence.append(ev)
            result.origin_candidates.append(cand)
            return

        if strong_cdn or domain_behind_cdn:
            result.target_verdict = "edge"
            provider = ", ".join(strong_cdn) or domain_behind_cdn
            result.evidence.append(Evidence(
                source="Target Assessment",
                finding=f"Resolved IP {ip} behaves as a {provider} edge (CDN signatures on web ports)",
                evidence_type=EvidenceType.STRONG, polarity=CONTRADICTS,
            ))
            return

        answered = [p for p, d in proxy_results.items() if d.http_fingerprint and d.http_fingerprint.status_code]
        if answered or direct_services:
            result.target_verdict = "origin"
            ports = sorted(set(answered) | set(direct_services))
            ev = Evidence(
                source="Target Assessment",
                finding=(f"No CDN/WAF signatures on {ip} (ports {ports}); the domain appears to be "
                         f"served directly from this IP"),
                evidence_type=EvidenceType.STRONG if direct_services else EvidenceType.MODERATE,
            )
            result.evidence.append(ev)
            cand = OriginCandidate(ip=ip, confidence_score=0.6 if direct_services else 0.5, source_ports=ports,
                                   reasoning="Resolved IP shows no CDN/WAF in front of it")
            cand.evidence.append(ev)
            result.origin_candidates.append(cand)

    def _collect_leaks(self, result: CorrelationResult, proxy_results: Dict[int, ProxyDetectionResult]) -> None:
        for port, det in proxy_results.items():
            leaked: List[Tuple[str, str]] = []
            for ev in det.evidence:
                if ev.source.startswith("HTTP Header Leak") and isinstance(ev.raw_data, dict):
                    for ip in ev.raw_data.get("ips", []):
                        leaked.append((ip, ev.source.split(": ", 1)[-1]))
            if det.tls_info:
                for ip in det.tls_info.san_ips:
                    if not is_private_ip(ip):
                        leaked.append((ip, "certificate IP SAN"))

            for ip, how in leaked:
                if ip == result.target_ip:
                    continue
                cand = OriginCandidate(ip=ip, confidence_score=0.55, source_ports=[port],
                                       reasoning=f"Leaked by {how} on port {port}")
                cand.evidence.append(Evidence(
                    source="Leak Correlation",
                    finding=f"{ip} leaked via {how} on port {port} of {result.target_ip}",
                    evidence_type=EvidenceType.STRONG,
                    polarity=NEUTRAL,  # the leak itself is scored from the detector's evidence
                ))
                result.origin_candidates.append(cand)

    def _detect_inconsistencies(self, result: CorrelationResult, proxy_results: Dict[int, ProxyDetectionResult]) -> None:
        if len(result.providers) > 1:
            summary = ", ".join(f"{p}: {sorted(ports)}" for p, ports in result.providers.items())
            msg = f"Different providers detected on different ports: {summary}"
            result.inconsistencies.append(msg)
            result.evidence.append(Evidence(
                source="Provider Inconsistency", finding=msg,
                evidence_type=EvidenceType.MODERATE, polarity=NEUTRAL,
            ))

        servers: Dict[str, List[int]] = {}
        for port, det in proxy_results.items():
            fp = det.http_fingerprint
            if fp and fp.server:
                servers.setdefault(fp.server, []).append(port)
        if len(servers) > 1:
            result.evidence.append(Evidence(
                source="Server Header Correlation",
                finding=f"Different server signatures across ports: "
                        + "; ".join(f"{s} on {sorted(p)}" for s, p in servers.items()),
                evidence_type=EvidenceType.MODERATE, polarity=NEUTRAL,
            ))
