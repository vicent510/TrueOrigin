# Confidence scoring module
# Log-odds evidence model: every piece of evidence adds or subtracts weight
# (according to its strength, category and polarity) from a prior that
# depends on how the candidate was discovered. Per-category caps stop
# repeated evidence of the same kind from inflating the result, and hard
# rules handle facts that override everything else (e.g. CDN edge IPs).

import math
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum

from .utils import Evidence, EvidenceType, OriginCandidate, SUPPORTS, CONTRADICTS


class EvidenceCategory(Enum):
    VALIDATION = "origin_validation"
    HEADER_LEAK = "header_leak"
    DNS_DISCOVERY = "dns_discovery"
    CERTIFICATE = "certificate"
    CORRELATION = "correlation"
    INFRASTRUCTURE = "infrastructure"
    BEHAVIORAL = "behavioral"


@dataclass
class ScoredCandidate:
    ip: str
    final_score: float
    confidence_level: str          # high | medium | low
    verdict: str = ""
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    evidence_summary: List[str] = field(default_factory=list)
    supporting: List[str] = field(default_factory=list)
    contradicting: List[str] = field(default_factory=list)
    reasoning: str = ""
    warnings: List[str] = field(default_factory=list)
    prior: float = 0.0
    is_cdn_edge: bool = False
    provider_hint: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    network_name: Optional[str] = None
    country: Optional[str] = None
    source_ports: List[int] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    validated: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "ip": self.ip,
            "confidence_score": round(self.final_score, 3),
            "confidence_level": self.confidence_level,
            "verdict": self.verdict,
            "validated": self.validated,
            "is_cdn_edge": self.is_cdn_edge,
            "provider_hint": self.provider_hint,
            "asn": self.asn,
            "org": self.org,
            "network": self.network_name,
            "country": self.country,
            "sources": self.sources,
            "source_ports": self.source_ports,
            "reasoning": self.reasoning,
            "prior": round(self.prior, 3),
            "score_breakdown": {k: round(v, 3) for k, v in self.score_breakdown.items()},
            "supporting_evidence": self.supporting,
            "contradicting_evidence": self.contradicting,
            "warnings": self.warnings,
        }


def _logit(p: float) -> float:
    p = min(0.99, max(0.01, p))
    return math.log(p / (1 - p))


def _sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x))


class ConfidenceScorer:
    # Weight of one piece of evidence, in log-odds units
    EVIDENCE_WEIGHTS = {
        EvidenceType.CONFIRMED: 2.5,
        EvidenceType.STRONG: 1.5,
        EvidenceType.MODERATE: 0.7,
        EvidenceType.WEAK: 0.25,
    }

    CATEGORY_WEIGHTS = {
        EvidenceCategory.VALIDATION: 1.3,
        EvidenceCategory.HEADER_LEAK: 1.0,
        EvidenceCategory.CERTIFICATE: 1.0,
        EvidenceCategory.CORRELATION: 0.9,
        EvidenceCategory.DNS_DISCOVERY: 0.7,
        EvidenceCategory.INFRASTRUCTURE: 0.6,
        EvidenceCategory.BEHAVIORAL: 0.4,
    }

    # Max absolute contribution of a single category (diminishing returns)
    CATEGORY_CAPS = {
        EvidenceCategory.VALIDATION: 4.5,
        EvidenceCategory.HEADER_LEAK: 2.5,
        EvidenceCategory.CERTIFICATE: 2.0,
        EvidenceCategory.CORRELATION: 2.0,
        EvidenceCategory.DNS_DISCOVERY: 1.2,
        EvidenceCategory.INFRASTRUCTURE: 3.0,
        EvidenceCategory.BEHAVIORAL: 0.8,
    }

    SOURCE_CATEGORIES = [
        ("origin validation", EvidenceCategory.VALIDATION),
        ("http header leak", EvidenceCategory.HEADER_LEAK),
        ("leak correlation", EvidenceCategory.HEADER_LEAK),
        ("tls", EvidenceCategory.CERTIFICATE),
        ("certificate", EvidenceCategory.CERTIFICATE),
        ("dns", EvidenceCategory.DNS_DISCOVERY),
        ("subdomain", EvidenceCategory.DNS_DISCOVERY),
        ("spf", EvidenceCategory.DNS_DISCOVERY),
        ("mx ", EvidenceCategory.DNS_DISCOVERY),
        ("cname", EvidenceCategory.DNS_DISCOVERY),
        ("target assessment", EvidenceCategory.CORRELATION),
        ("proxy detection", EvidenceCategory.CORRELATION),
        ("provider signature", EvidenceCategory.CORRELATION),
        ("correlation", EvidenceCategory.CORRELATION),
        ("ip intelligence", EvidenceCategory.INFRASTRUCTURE),
        ("cdn range", EvidenceCategory.INFRASTRUCTURE),
        ("rdap", EvidenceCategory.INFRASTRUCTURE),
    ]

    CONFIDENCE_THRESHOLDS = {"high": 0.75, "medium": 0.45, "low": 0.0}

    EDGE_CAP = 0.15
    VALIDATED_FLOOR = 0.85
    UNVALIDATED_CAP = 0.85   # without a content match, never claim more than "likely"

    def score_candidates(self, candidates: List[OriginCandidate]) -> List[ScoredCandidate]:
        scored = [self._score_single_candidate(c) for c in candidates]
        scored.sort(key=lambda c: (c.final_score, c.validated), reverse=True)
        return scored

    def categorize(self, evidence: Evidence) -> EvidenceCategory:
        src = (evidence.source or "").lower() + " "
        for key, category in self.SOURCE_CATEGORIES:
            if key in src:
                return category
        return EvidenceCategory.BEHAVIORAL

    def _score_single_candidate(self, candidate: OriginCandidate) -> ScoredCandidate:
        prior = min(0.9, max(0.05, candidate.confidence_score or 0.3))
        per_category: Dict[EvidenceCategory, float] = {}
        supporting: List[str] = []
        contradicting: List[str] = []
        summary: List[str] = []
        warnings: List[str] = []
        validated = False
        vhost_confirmed = False

        seen = set()
        for ev in candidate.evidence:
            key = (ev.source, ev.finding)
            if key in seen:
                continue
            seen.add(key)
            summary.append(f"[{ev.evidence_type.value}] {ev.source}: {ev.finding}")
            if ev.polarity == SUPPORTS:
                supporting.append(f"[{ev.evidence_type.value}] {ev.finding}")
            elif ev.polarity == CONTRADICTS:
                contradicting.append(f"[{ev.evidence_type.value}] {ev.finding}")
            else:
                continue

            category = self.categorize(ev)
            weight = self.EVIDENCE_WEIGHTS[ev.evidence_type] * self.CATEGORY_WEIGHTS[category] * ev.polarity
            per_category[category] = per_category.get(category, 0.0) + weight

            if category == EvidenceCategory.VALIDATION and ev.evidence_type == EvidenceType.CONFIRMED and ev.polarity == SUPPORTS:
                validated = True
                if isinstance(ev.raw_data, dict) and ev.raw_data.get("vhost_routing"):
                    vhost_confirmed = True

        breakdown: Dict[str, float] = {}
        total = _logit(prior)
        for category, value in per_category.items():
            cap = self.CATEGORY_CAPS[category]
            clipped = max(-cap, min(cap, value))
            breakdown[category.value] = clipped
            total += clipped
        final = _sigmoid(total)

        # Hard rules
        if candidate.is_cdn_edge:
            provider = f" ({candidate.provider_hint})" if candidate.provider_hint else ""
            warnings.append(f"IP belongs to a CDN/edge network{provider}: it cannot be the origin")
            final = min(final, self.EDGE_CAP)
        elif vhost_confirmed:
            final = max(final, self.VALIDATED_FLOOR + 0.1)
        elif validated:
            final = max(final, self.VALIDATED_FLOOR)
        else:
            final = min(final, self.UNVALIDATED_CAP)

        if not supporting:
            warnings.append("No evidence supports this IP being the origin")
        elif not validated and all("[weak]" in s or "[moderate]" in s for s in supporting):
            warnings.append("Only weak/moderate indicators: verify manually before relying on it")
        if validated and not vhost_confirmed:
            warnings.append("Content matched but the server answers the same for any Host; could be a mirror or a shared default site")

        level = self._get_confidence_level(final)
        return ScoredCandidate(
            ip=candidate.ip,
            final_score=final,
            confidence_level=level,
            verdict=self._verdict(final, candidate.is_cdn_edge, validated, vhost_confirmed),
            score_breakdown=breakdown,
            evidence_summary=summary,
            supporting=supporting,
            contradicting=contradicting,
            reasoning=candidate.reasoning or "Derived from collected evidence",
            warnings=warnings,
            prior=prior,
            is_cdn_edge=candidate.is_cdn_edge,
            provider_hint=candidate.provider_hint,
            asn=candidate.asn,
            org=candidate.org,
            network_name=candidate.network_name,
            country=candidate.country,
            source_ports=sorted(set(candidate.source_ports)),
            sources=[s.strip() for s in (candidate.reasoning or "").split(";") if s.strip()],
            validated=validated,
        )

    @staticmethod
    def _verdict(score: float, edge: bool, validated: bool, vhost: bool) -> str:
        if edge:
            return "CDN edge (not origin)"
        if validated and vhost:
            return "Confirmed origin"
        if validated:
            return "Origin (content match)"
        if score >= 0.75:
            return "Likely origin"
        if score >= 0.45:
            return "Possible origin"
        return "Unlikely"

    def _get_confidence_level(self, score: float) -> str:
        if score >= self.CONFIDENCE_THRESHOLDS["high"]:
            return "high"
        if score >= self.CONFIDENCE_THRESHOLDS["medium"]:
            return "medium"
        return "low"

    def explain_score(self, sc: ScoredCandidate) -> str:
        lines = [
            f"IP: {sc.ip}",
            f"Final Score: {sc.final_score:.0%} ({sc.confidence_level.upper()}) - {sc.verdict}",
            f"Prior: {sc.prior:.0%}",
            "Score Breakdown (log-odds):",
        ]
        for category, value in sorted(sc.score_breakdown.items(), key=lambda x: abs(x[1]), reverse=True):
            lines.append(f"  - {category}: {value:+.2f}")
        for w in sc.warnings:
            lines.append(f"  ! {w}")
        return "\n".join(lines)
