# Output formatting module
# Renders the analysis report as console text, JSON or Markdown.

import json
import os
import sys
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime

from . import __version__
from .utils import Evidence, EvidenceType, PortInfo, SUPPORTS, CONTRADICTS
from .scoring import ScoredCandidate


@dataclass
class AnalysisReport:
    target: str
    target_ip: Optional[str] = None
    target_type: Optional[str] = None
    domain: Optional[str] = None
    all_ips: List[str] = field(default_factory=list)
    reachable: bool = False
    error: Optional[str] = None
    open_ports: List[PortInfo] = field(default_factory=list)
    filtered_ports: int = 0
    proxy_results: Dict[int, Any] = field(default_factory=dict)
    target_verdict: str = "unknown"
    inconsistencies: List[str] = field(default_factory=list)
    dns: Optional[Any] = None
    validations: Dict[str, List[Any]] = field(default_factory=dict)
    baseline: Dict[str, Dict[str, object]] = field(default_factory=dict)
    candidates: List[ScoredCandidate] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    started_at: datetime = field(default_factory=datetime.now)
    duration_s: float = 0.0
    options: Dict[str, Any] = field(default_factory=dict)


class ResultFormatter:
    COLORS = {
        "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
        "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
        "blue": "\033[94m", "cyan": "\033[96m", "gray": "\033[90m",
    }

    def __init__(self, use_colors: Optional[bool] = None, verbose: bool = False):
        if use_colors is None:
            use_colors = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.use_colors = use_colors
        self.verbose = verbose

    def _c(self, color: str, text: str) -> str:
        if not self.use_colors or color not in self.COLORS:
            return text
        return f"{self.COLORS[color]}{text}{self.COLORS['reset']}"

    # ------------------------------------------------------------ sections

    def format_banner(self) -> str:
        title = f"TrueOrigin v{__version__}"
        sub = "Origin IP Discovery & Proxy Analysis"
        return "\n".join([
            "",
            "+" + "=" * 62 + "+",
            "|" + title.center(62) + "|",
            "|" + sub.center(62) + "|",
            "+" + "=" * 62 + "+",
        ])

    def section(self, title: str) -> str:
        line = "=" * 64
        return f"\n{self._c('cyan', line)}\n{self._c('bold', title)}\n{self._c('cyan', line)}"

    def format_validation(self, r: AnalysisReport) -> str:
        lines = [self.section("Target")]
        lines.append(f"  Target:       {r.target} ({r.target_type or 'unknown'})")
        lines.append(f"  Resolved IP:  {r.target_ip or 'N/A'}")
        if len(r.all_ips) > 1:
            lines.append(f"  All IPv4:     {', '.join(r.all_ips)}")
        if r.dns is not None and getattr(r.dns, "ipv6_ips", None):
            lines.append(f"  IPv6:         {', '.join(r.dns.ipv6_ips[:4])}")
        status = self._c("green", "Reachable") if r.reachable else self._c("red", "Not reachable")
        lines.append(f"  Status:       {status}")
        if r.error:
            lines.append(f"  Error:        {self._c('red', r.error)}")
        return "\n".join(lines)

    def format_ports(self, r: AnalysisReport) -> str:
        lines = [self.section("Ports & Proxy Detection")]
        if not r.open_ports:
            lines.append(f"  {self._c('yellow', 'No open ports found')}")
            return "\n".join(lines)
        lines.append(f"  {len(r.open_ports)} open, {r.filtered_ports} filtered\n")
        lines.append(f"  {'PORT':<7}{'SERVICE':<16}{'FRONT':<24}{'HTTP':<6}{'SERVER':<22}TITLE")
        lines.append("  " + "-" * 92)
        for p in r.open_ports:
            det = r.proxy_results.get(p.port)
            fp = getattr(det, "http_fingerprint", None)
            if p.is_proxied:
                front = self._c("yellow", f"{(p.proxy_provider or 'proxy')[:14]} {det.confidence:.0%}" if det else "proxied")
                pad = 24 + (len(front) - len(self._strip(front)))
            else:
                front = self._c("green", "direct")
                pad = 24 + (len(front) - len(self._strip(front)))
            status = str(fp.status_code) if fp and fp.status_code else "-"
            server = (fp.server or "-")[:20] if fp else "-"
            title = (fp.title or "")[:30] if fp else ""
            lines.append(f"  {p.port:<7}{(p.service or '?')[:15]:<16}{front:<{pad}}{status:<6}{server:<22}{title}")
            if self.verbose and det and det.signals:
                lines.append(self._c("gray", f"         signals: {', '.join(det.signals[:8])}"))
            if p.banner and self.verbose and not fp:
                lines.append(self._c("gray", f"         banner: {p.banner[:80]!r}"))

        tls_lines = []
        for port, det in r.proxy_results.items():
            tls = getattr(det, "tls_info", None)
            if tls and tls.has_tls:
                valid = {True: "valid chain", False: self._c("yellow", "untrusted chain"), None: "chain n/a"}[tls.chain_valid]
                exp = f", expires {tls.not_after:%Y-%m-%d}" if tls.not_after else ""
                tls_lines.append(f"  {port:<7}CN={tls.subject_cn or '?'}  issuer={tls.issuer_org or '?'}  "
                                 f"{len(tls.san_domains)} SANs  {tls.protocol_version or ''}  {valid}{exp}")
        if tls_lines:
            lines.append("\n  TLS certificates:")
            lines.extend(tls_lines)

        verdict_txt = {
            "edge": self._c("yellow", "The resolved IP is a CDN/proxy edge; the origin is hidden"),
            "origin": self._c("green", "No CDN/WAF detected; the resolved IP appears to be the origin"),
            "mixed": self._c("green", "CDN-like web front but direct services exposed on the same IP"),
            "unknown": self._c("gray", "Could not determine whether the resolved IP is an edge"),
        }.get(r.target_verdict, r.target_verdict)
        lines.append(f"\n  Assessment: {verdict_txt}")
        for inc in r.inconsistencies:
            lines.append(f"  {self._c('yellow', '!')} {inc}")
        return "\n".join(lines)

    def format_dns(self, r: AnalysisReport) -> str:
        d = r.dns
        if d is None:
            return ""
        lines = [self.section("DNS Intelligence")]
        if d.cname_chain:
            cdn = f"  ({self._c('yellow', d.cdn_via_cname)})" if d.cdn_via_cname else ""
            lines.append(f"  CNAME:      {' -> '.join(d.cname_chain)}{cdn}")
        if d.ns_records:
            prov = f"  ({d.dns_provider})" if d.dns_provider else ""
            lines.append(f"  NS:         {', '.join(d.ns_records[:4])}{prov}")
        for mx in d.mx_records[:6]:
            tag = self._c("gray", " third-party") if mx["third_party"] else ""
            lines.append(f"  MX:         {mx['preference']:>3} {mx['host']} -> {', '.join(mx['ips']) or '?'}{tag}")
        if d.spf_record:
            lines.append(f"  SPF:        {d.spf_record[:110]}")
        if d.wildcard_ips:
            lines.append(f"  Wildcard:   *.{d.target} -> {', '.join(d.wildcard_ips)} {self._c('gray', '(filtered out)')}")
        if d.ct_subdomains:
            lines.append(f"  CT logs:    {len(d.ct_subdomains)} hostnames found")
        interesting = {h: ips for h, ips in d.subdomains.items() if set(ips) - set(d.forward_ips)}
        lines.append(f"  Subdomains: {len(d.subdomains)} resolved, {len(interesting)} outside the main IPs")
        limit = None if self.verbose else 12
        for host, ips in list(sorted(interesting.items()))[:limit]:
            lines.append(f"    {host:<40} {', '.join(ips[:4])}")
        if limit and len(interesting) > limit:
            lines.append(self._c("gray", f"    ... {len(interesting) - limit} more (use -v)"))
        return "\n".join(lines)

    def format_candidates(self, r: AnalysisReport) -> str:
        lines = [self.section("Origin IP Candidates")]
        cands = [c for c in r.candidates if self.verbose or not c.is_cdn_edge]
        hidden = len(r.candidates) - len(cands)
        if not cands:
            lines.append(f"  {self._c('yellow', 'No origin candidates identified')}")
            if hidden:
                lines.append(self._c("gray", f"  ({hidden} CDN edge IP(s) discarded; use -v to list)"))
            return "\n".join(lines)

        limit = len(cands) if self.verbose else 10
        for i, c in enumerate(cands[:limit], 1):
            color = {"high": "green", "medium": "yellow"}.get(c.confidence_level, "red")
            if c.is_cdn_edge:
                color = "gray"
            lines.append(f"\n  #{i} {self._c('bold', c.ip)}  {self._c(color, f'{c.final_score:.0%} {c.confidence_level.upper()}')}  - {c.verdict}")
            owner = " | ".join(x for x in [c.asn, c.org, c.country] if x)
            if owner:
                lines.append(f"     Network:  {owner}")
            if c.sources:
                lines.append(f"     Found by: {'; '.join(c.sources)[:160]}")
            for v in r.validations.get(c.ip, []):
                if v.level in ("confirmed", "strong", "weak"):
                    vc = {"confirmed": "green", "strong": "green", "weak": "yellow"}[v.level]
                    lines.append(f"     Check:    {'HTTPS' if v.https else 'HTTP'}/{v.port} {self._c(vc, v.level.upper())} "
                                 f"status={v.status} sim={v.similarity:.0%}"
                                 + (f" title='{(v.title or '')[:40]}'" if v.title else ""))
            n = None if self.verbose else 3
            for s in c.supporting[:n]:
                lines.append(f"     {self._c('green', '+')} {s[:150]}")
            for s in c.contradicting[:n]:
                lines.append(f"     {self._c('red', '-')} {s[:150]}")
            for w in c.warnings:
                lines.append(f"     {self._c('yellow', '!')} {w}")
        if hidden:
            lines.append(self._c("gray", f"\n  ({hidden} CDN edge IP(s) discarded; use -v to list)"))
        if len(cands) > limit:
            lines.append(self._c("gray", f"  ... {len(cands) - limit} more candidates (use -v or --json)"))
        return "\n".join(lines)

    def format_evidence(self, r: AnalysisReport) -> str:
        lines = [self.section("Evidence Chain")]
        if not r.evidence:
            lines.append(f"  {self._c('yellow', 'No evidence collected')}")
            return "\n".join(lines)
        max_display = None if self.verbose else 8
        for etype, title in [(EvidenceType.CONFIRMED, "Confirmed"), (EvidenceType.STRONG, "Strong"),
                             (EvidenceType.MODERATE, "Moderate"), (EvidenceType.WEAK, "Weak")]:
            group = [e for e in r.evidence if e.evidence_type == etype]
            if not group:
                continue
            lines.append(f"\n  {title} ({len(group)}):")
            for ev in group[:max_display]:
                mark = {SUPPORTS: self._c("green", "+"), CONTRADICTS: self._c("red", "-")}.get(ev.polarity, self._c("gray", "."))
                lines.append(f"    {mark} [{ev.source}] {ev.finding[:160]}")
            if max_display and len(group) > max_display:
                lines.append(self._c("gray", f"    ... {len(group) - max_display} more (use -v)"))
        return "\n".join(lines)

    def recommendations(self, r: AnalysisReport) -> List[str]:
        recs: List[str] = []
        top = next((c for c in r.candidates if not c.is_cdn_edge), None)
        if r.target_verdict == "origin":
            recs.append("The site is not behind a CDN/WAF: the resolved IP is directly exposed.")
        if top and top.validated:
            recs.append(f"{top.ip} serves the site directly. If a CDN/WAF is in use, restrict the origin "
                        f"firewall to the provider's IP ranges (or use authenticated origin pulls / a tunnel).")
        elif top and top.confidence_level != "low" and r.domain and top.ip != r.target_ip:
            recs.append(f"Verify {top.ip} manually (e.g. curl -sk --resolve {r.domain}:443:{top.ip} "
                        f"https://{r.domain}/) before drawing conclusions.")
        elif top and top.confidence_level != "low" and top.ip != r.target_ip:
            recs.append(f"Verify {top.ip} manually: it was not validated against the site's content.")
        if r.dns is not None:
            if any(not mx["third_party"] and mx["ips"] for mx in r.dns.mx_records):
                recs.append("Self-hosted MX records point to infrastructure that may share hosts with the web origin; "
                            "keep mail on separate IPs.")
            if r.dns.spf_ips:
                recs.append("SPF exposes specific server IPs; check none of them is the web origin.")
            leaks = [h for h, ips in r.dns.subdomains.items() if set(ips) & {c.ip for c in r.candidates if c.validated}]
            if leaks:
                recs.append(f"Subdomains that bypass the CDN and reveal the origin: {', '.join(sorted(leaks)[:5])}. "
                            f"Proxy them through the CDN or move them to separate infrastructure.")
        if any(e.source.startswith("HTTP Header Leak") for e in r.evidence):
            recs.append("Remove response headers that disclose backend IPs (X-Real-IP, X-Backend-Server, ...).")
        if r.target_verdict == "edge" and not (top and top.validated):
            tips = [] if r.options.get("ct") else ["--ct (Certificate Transparency)"]
            tips.append("a larger --wordlist")
            if not r.options.get("extended") and not r.options.get("ports"):
                tips.append("-e (extended ports)")
            recs.append(f"No origin confirmed. Try {', '.join(tips)}.")
        recs.append("Treat unvalidated candidates as hypotheses; corroborate with authorized evidence.")
        return recs

    def format_recommendations(self, r: AnalysisReport) -> str:
        lines = [self.section("Recommendations")]
        lines.extend(f"  - {x}" for x in self.recommendations(r))
        return "\n".join(lines)

    def format_summary(self, r: AnalysisReport) -> str:
        confirmed = [c.ip for c in r.candidates if c.validated and not c.is_cdn_edge]
        likely = [c.ip for c in r.candidates if not c.validated and not c.is_cdn_edge and c.confidence_level == "high"]
        parts = [f"Done in {r.duration_s:.1f}s."]
        if confirmed:
            parts.append(self._c("green", f"Confirmed origin: {', '.join(confirmed)}"))
        elif likely:
            parts.append(self._c("yellow", f"Likely origin: {', '.join(likely)}"))
        else:
            parts.append("No origin confirmed.")
        return "\n" + " ".join(parts) + "\n" + self._c("gray", "Results are inferences for authorized testing only.")

    def render_text(self, r: AnalysisReport) -> str:
        parts = [self.format_banner(), self.format_validation(r)]
        if r.reachable:
            parts += [self.format_ports(r), self.format_dns(r), self.format_candidates(r)]
            parts += [self.format_evidence(r), self.format_recommendations(r)]
        parts.append(self.format_summary(r))
        return "\n".join(p for p in parts if p)

    @staticmethod
    def _strip(text: str) -> str:
        import re
        return re.sub(r"\033\[[0-9;]*m", "", text)

    # ------------------------------------------------------------- formats

    def to_dict(self, r: AnalysisReport) -> Dict[str, Any]:
        return {
            "meta": {
                "tool": "TrueOrigin",
                "version": __version__,
                "timestamp": r.started_at.isoformat(),
                "duration_s": round(r.duration_s, 2),
                "target": r.target,
                "target_type": r.target_type,
                "target_ip": r.target_ip,
                "all_ips": r.all_ips,
                "reachable": r.reachable,
                "error": r.error,
                "options": r.options,
            },
            "assessment": {
                "target_verdict": r.target_verdict,
                "inconsistencies": r.inconsistencies,
                "confirmed_origins": [c.ip for c in r.candidates if c.validated and not c.is_cdn_edge],
                "recommendations": self.recommendations(r) if r.reachable else [],
            },
            "open_ports": [
                {
                    "port": p.port, "service": p.service, "state": p.state,
                    "banner": p.banner, "is_proxied": p.is_proxied, "proxy_provider": p.proxy_provider,
                    "detection": r.proxy_results[p.port].to_dict() if p.port in r.proxy_results else None,
                }
                for p in r.open_ports
            ],
            "dns": r.dns.to_dict() if r.dns is not None else None,
            "origin_validation": {
                "baseline": r.baseline,
                "results": {ip: [v.to_dict() for v in recs] for ip, recs in r.validations.items()},
            },
            "origin_candidates": [c.to_dict() for c in r.candidates],
            "evidence": [e.to_dict() for e in r.evidence],
            "notes": r.notes,
            "disclaimer": "Results are inferences for authorized testing only",
        }

    def to_json(self, r: AnalysisReport) -> str:
        return json.dumps(self.to_dict(r), indent=2, ensure_ascii=False)

    def to_markdown(self, r: AnalysisReport) -> str:
        d = self.to_dict(r)
        out = [f"# TrueOrigin report: {r.target}", "",
               f"- **Date:** {r.started_at:%Y-%m-%d %H:%M}  ",
               f"- **Tool version:** {__version__}  ",
               f"- **Resolved IP:** {r.target_ip or 'N/A'}  ",
               f"- **Assessment:** {r.target_verdict}  ",
               f"- **Confirmed origins:** {', '.join(d['assessment']['confirmed_origins']) or 'none'}", ""]
        if r.open_ports:
            out += ["## Ports", "", "| Port | Service | Front | Provider | HTTP | Server |", "|---|---|---|---|---|---|"]
            for p in r.open_ports:
                det = r.proxy_results.get(p.port)
                fp = getattr(det, "http_fingerprint", None)
                out.append(f"| {p.port} | {p.service} | {'proxied' if p.is_proxied else 'direct'} | "
                           f"{p.proxy_provider or '-'} | {getattr(fp, 'status_code', None) or '-'} | {getattr(fp, 'server', None) or '-'} |")
            out.append("")
        if r.candidates:
            out += ["## Origin candidates", "", "| # | IP | Score | Verdict | Network | Found by |", "|---|---|---|---|---|---|"]
            for i, c in enumerate(r.candidates, 1):
                net = " / ".join(x for x in [c.asn, c.org, c.country] if x) or "-"
                out.append(f"| {i} | `{c.ip}` | {c.final_score:.0%} | {c.verdict} | {net} | {'; '.join(c.sources)[:80] or '-'} |")
            out.append("")
            for c in r.candidates:
                if c.is_cdn_edge:
                    continue
                out += [f"### {c.ip}", ""]
                out += [f"- ✅ {s}" for s in c.supporting] + [f"- ❌ {s}" for s in c.contradicting]
                out += [f"- ⚠️ {w}" for w in c.warnings] + [""]
        if r.dns is not None:
            dd = d["dns"]
            out += ["## DNS", ""]
            for label, key in [("CNAME chain", "cname_chain"), ("NS", "ns_records"), ("SPF IPs", "spf_ips"),
                               ("Wildcard IPs", "wildcard_ips")]:
                if dd.get(key):
                    out.append(f"- **{label}:** {', '.join(map(str, dd[key]))}")
            for mx in dd.get("mx_records", []):
                out.append(f"- **MX:** {mx['host']} → {', '.join(mx['ips'])}{' (third-party)' if mx['third_party'] else ''}")
            out.append("")
        out += ["## Recommendations", ""] + [f"- {x}" for x in d["assessment"]["recommendations"]] + [""]
        out += ["## Evidence", ""]
        for e in r.evidence:
            sign = {SUPPORTS: "+", CONTRADICTS: "−"}.get(e.polarity, "·")
            out.append(f"- `{e.evidence_type.value}` {sign} **{e.source}** — {e.finding}")
        out += ["", "_Results are inferences for authorized security testing only._", ""]
        return "\n".join(out)
