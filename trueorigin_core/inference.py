# Origin validation engine
# Confirms candidates by requesting the site directly from each candidate IP
# with the real Host/SNI, comparing against the public (CDN) response, and
# using a random-Host negative control to prove virtual-host routing.

import difflib
import random
import re
import ssl
import string
import concurrent.futures
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field

from .utils import Evidence, EvidenceType, OriginCandidate, is_valid_ip, is_private_ip, NEUTRAL, CONTRADICTS
from .fingerprint import http_request, HTTPResponse


@dataclass
class ValidationRecord:
    ip: str
    port: int
    https: bool
    level: str                      # confirmed | strong | weak | no_match | error
    similarity: float = 0.0
    status: Optional[int] = None
    title: Optional[str] = None
    server: Optional[str] = None
    cert_covers_domain: Optional[bool] = None
    vhost_routing: Optional[bool] = None
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "port": self.port, "https": self.https, "level": self.level,
            "similarity": round(self.similarity, 3), "status": self.status,
            "title": self.title, "server": self.server,
            "cert_covers_domain": self.cert_covers_domain,
            "vhost_routing": self.vhost_routing, "notes": self.notes,
        }


@dataclass
class InferenceResult:
    target: str
    techniques_applied: List[str] = field(default_factory=list)
    origin_candidates: List[OriginCandidate] = field(default_factory=list)
    validations: Dict[str, List[ValidationRecord]] = field(default_factory=dict)
    baseline: Dict[str, Dict[str, object]] = field(default_factory=dict)
    evidence: List[Evidence] = field(default_factory=list)
    analysis_notes: List[str] = field(default_factory=list)


_TAG_RE = re.compile(r"<(script|style|noscript)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_RE = re.compile(r"<[^>]+>")
_VOLATILE_RE = re.compile(r"\b[0-9a-f]{16,}\b|\b\d{5,}\b|nonce=\"[^\"]*\"", re.IGNORECASE)


def normalize_body(body: bytes, limit: int = 120000) -> str:
    text = body[:limit].decode("utf-8", errors="ignore")
    text = _TAG_RE.sub(" ", text)
    text = _HTML_RE.sub(" ", text)
    text = _VOLATILE_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def content_similarity(a: bytes, b: bytes) -> float:
    # Blend of token-set Jaccard (robust to reordering) and sequence ratio
    # (sensitive to structure), computed on de-noised visible text.
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    na, nb = normalize_body(a), normalize_body(b)
    if not na and not nb:
        return 1.0 if len(a) == len(b) else 0.5
    ta, tb = set(na.split()), set(nb.split())
    jaccard = len(ta & tb) / max(1, len(ta | tb))
    ratio = difflib.SequenceMatcher(None, na[:6000], nb[:6000], autojunk=False).ratio()
    return 0.5 * jaccard + 0.5 * ratio


def _norm_location(loc: Optional[str]) -> Optional[str]:
    if not loc:
        return None
    return re.sub(r"^https?://", "", loc.strip().lower()).rstrip("/")


class InferenceEngine:
    VALIDATION_PORTS: List[Tuple[int, bool]] = [(443, True), (80, False)]

    def __init__(self, timeout: float = 5.0, threads: int = 8, max_candidates: int = 25):
        self.timeout = timeout
        self.threads = max(1, threads)
        self.max_candidates = max_candidates

    def analyze(
        self,
        target: str,
        target_ip: str,
        domain: Optional[str] = None,
        existing_candidates: Optional[List[OriginCandidate]] = None,
        extra_ports: Optional[List[Tuple[int, bool]]] = None,
    ) -> InferenceResult:
        result = InferenceResult(target=target)
        result.origin_candidates = list(existing_candidates or [])
        if not domain:
            result.analysis_notes.append("Origin validation requires a domain target; skipped")
            return result

        result.techniques_applied.append("origin_validation")
        ports = list(self.VALIDATION_PORTS) + [p for p in (extra_ports or []) if p not in self.VALIDATION_PORTS]

        baselines = self._baselines(domain, ports, result)

        ips = []
        for c in result.origin_candidates:
            if c.ip and is_valid_ip(c.ip) and not is_private_ip(c.ip) and c.ip not in ips:
                ips.append(c.ip)
        if len(ips) > self.max_candidates:
            result.analysis_notes.append(
                f"{len(ips)} candidates found; validating the top {self.max_candidates} by prior confidence")
            ranked = sorted(result.origin_candidates, key=lambda c: c.confidence_score, reverse=True)
            ips = [c.ip for c in ranked if c.ip in ips][: self.max_candidates]

        jobs = [(ip, port, https) for ip in ips for port, https in ports]
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as pool:
            records = list(pool.map(lambda j: self._validate(domain, j[0], j[1], j[2], baselines), jobs))

        by_ip = {c.ip: c for c in result.origin_candidates}
        for rec in records:
            if rec.level == "error":
                continue
            result.validations.setdefault(rec.ip, []).append(rec)
            ev = self._record_evidence(domain, rec)
            if ev:
                result.evidence.append(ev)
                if rec.ip in by_ip:
                    by_ip[rec.ip].evidence.append(ev)

        if not any(r.level == "confirmed" for recs in result.validations.values() for r in recs):
            result.evidence.append(Evidence(
                source="Origin Validation",
                finding=f"No candidate served {domain}'s content when queried directly",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
        return result

    # ------------------------------------------------------------ internals

    def _fetch(self, host: str, port: int, https: bool, host_header: str, sni: Optional[str]) -> Optional[HTTPResponse]:
        try:
            resp = http_request(host, port, https, host_header=host_header, sni=sni, timeout=self.timeout)
            return resp if resp.status_code is not None else None
        except (OSError, ssl.SSLError, ValueError):
            return None

    def _baselines(self, domain: str, ports: List[Tuple[int, bool]], result: InferenceResult) -> Dict[Tuple[int, bool], HTTPResponse]:
        baselines: Dict[Tuple[int, bool], HTTPResponse] = {}
        for port, https in ports:
            resp = self._fetch(domain, port, https, domain, domain if https else None)
            if resp:
                baselines[(port, https)] = resp
                result.baseline[f"{'https' if https else 'http'}:{port}"] = {
                    "status": resp.status_code, "title": resp.title,
                    "server": resp.headers.get("server"), "location": resp.headers.get("location"),
                    "body_size": len(resp.body),
                }
        if not baselines:
            result.evidence.append(Evidence(
                source="Origin Validation",
                finding=f"Could not fetch a public baseline for {domain}; only certificate checks are possible",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
        return baselines

    def _validate(self, domain: str, ip: str, port: int, https: bool, baselines: Dict[Tuple[int, bool], HTTPResponse]) -> ValidationRecord:
        rec = ValidationRecord(ip=ip, port=port, https=https, level="error")
        cand = self._fetch(ip, port, https, domain, domain if https else None)
        if not cand:
            return rec

        rec.status = cand.status_code
        rec.title = cand.title
        rec.server = cand.headers.get("server")
        if https and cand.tls:
            rec.cert_covers_domain = cand.tls.covers(domain)

        base = baselines.get((port, https))
        loc_match = False
        if base:
            rec.similarity = content_similarity(base.body, cand.body)
            status_match = base.status_code == cand.status_code
            title_match = bool(base.title and cand.title and base.title == cand.title)
            b_loc, c_loc = _norm_location(base.headers.get("location")), _norm_location(cand.headers.get("location"))
            loc_match = bool(b_loc and c_loc and b_loc == c_loc)
            if status_match:
                rec.notes.append("status match")
            if title_match:
                rec.notes.append("title match")
            if loc_match:
                rec.notes.append(f"same redirect -> {c_loc}")
            substantial = len(base.body) > 512 and len(cand.body) > 512

            if status_match and (
                (substantial and rec.similarity >= 0.9)
                or (title_match and rec.similarity >= 0.7)
            ):
                rec.level = "confirmed"
            elif status_match and (title_match or loc_match or (substantial and rec.similarity >= 0.6)):
                rec.level = "strong"
            elif rec.similarity >= 0.5 and substantial:
                rec.level = "weak"
            else:
                rec.level = "no_match"
        else:
            rec.level = "no_match"

        if rec.cert_covers_domain:
            rec.notes.append(f"certificate valid for {domain}")
            if rec.level == "no_match":
                rec.level = "weak"

        # Negative control: does the server route by Host? If a random Host
        # yields different content, the match above is specific to the domain.
        if rec.level in ("confirmed", "strong"):
            bogus = "".join(random.choices(string.ascii_lowercase, k=12)) + ".invalid"
            ctrl = self._fetch(ip, port, https, bogus, bogus if https else None)
            if ctrl is None:
                rec.vhost_routing = True
                rec.notes.append("random Host rejected (virtual-host routing)")
            else:
                ctrl_sim = content_similarity(cand.body, ctrl.body)
                same = ctrl.status_code == cand.status_code and ctrl_sim >= 0.9
                rec.vhost_routing = not same
                rec.notes.append("random Host returns different content (virtual-host routing)" if not same
                                 else "random Host returns the same content (single-site server)")
                if same and rec.level == "strong" and not loc_match:
                    # Matches only by status/title and serves the same for any Host:
                    # a generic default page, not proof.
                    rec.level = "weak"
                    rec.notes.append("downgraded: generic response independent of Host")
        return rec

    def _record_evidence(self, domain: str, rec: ValidationRecord) -> Optional[Evidence]:
        scheme = "HTTPS" if rec.https else "HTTP"
        detail = f"similarity {rec.similarity:.0%}" + (f"; {', '.join(rec.notes)}" if rec.notes else "")
        raw = rec.to_dict()
        if rec.level == "confirmed":
            return Evidence(
                source="Origin Validation",
                finding=f"{rec.ip} serves {domain} directly over {scheme}/{rec.port} - content match confirmed ({detail})",
                evidence_type=EvidenceType.CONFIRMED, raw_data=raw,
            )
        if rec.level == "strong":
            return Evidence(
                source="Origin Validation",
                finding=f"{rec.ip} answers for {domain} over {scheme}/{rec.port} with a closely matching response ({detail})",
                evidence_type=EvidenceType.STRONG, raw_data=raw,
            )
        if rec.level == "weak":
            return Evidence(
                source="Origin Validation",
                finding=f"{rec.ip} shows partial signs of hosting {domain} over {scheme}/{rec.port} ({detail})",
                evidence_type=EvidenceType.MODERATE, raw_data=raw,
            )
        if rec.level == "no_match" and rec.status is not None:
            return Evidence(
                source="Origin Validation",
                finding=f"{rec.ip} answered {scheme}/{rec.port} (HTTP {rec.status}) but not with {domain}'s content ({detail})",
                evidence_type=EvidenceType.WEAK, raw_data=raw, polarity=CONTRADICTS,
            )
        return None
