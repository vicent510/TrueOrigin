#!/usr/bin/env python3
# TrueOrigin - Origin IP Discovery Tool
# For authorized security testing only.

import argparse
import concurrent.futures
import logging
import os
import sys
import time
from typing import Dict, List, Optional

from trueorigin_core import __version__
from trueorigin_core.validator import TargetValidator
from trueorigin_core.scanner import PortScanner
from trueorigin_core.proxy_detector import ProxyDetector
from trueorigin_core.dns_analysis import DNSAnalyzer, DNSAnalysisResult
from trueorigin_core.correlator import CrossPortCorrelator
from trueorigin_core.inference import InferenceEngine
from trueorigin_core.scoring import ConfidenceScorer
from trueorigin_core.output import ResultFormatter, AnalysisReport
from trueorigin_core.utils import (
    Evidence, OriginCandidate, setup_logging, enrich_candidate, merge_evidence,
)

# Prior probability that an IP is the origin, by how it was discovered
SOURCE_PRIORS = [
    (("origin", "direct", "backend", "bypass", "nocdn", "no-cdn", "real"), 0.5),
    (("dev", "staging", "stage", "test", "old", "legacy", "www2", "beta", "cpanel", "whm", "plesk", "ftp"), 0.42),
    (("mx ", "spf", "mail", "smtp", "webmail", "imap", "pop"), 0.35),
]
DEFAULT_DNS_PRIOR = 0.38


def dns_prior(sources: List[str]) -> float:
    best = DEFAULT_DNS_PRIOR
    for src in sources:
        s = src.lower()
        for keys, prior in SOURCE_PRIORS:
            label = s.split("subdomain ", 1)[-1].split(".", 1)[0] if s.startswith("subdomain ") else s
            if any(k in label or s.startswith(k) for k in keys):
                best = max(best, prior)
    # Several independent sources pointing to the same IP raise the prior
    return min(0.6, best + 0.04 * (len(sources) - 1))


def parse_ports(spec: str) -> List[int]:
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise argparse.ArgumentTypeError(f"invalid port(s): {bad[:5]}")
    return sorted(ports)


class TrueOrigin:
    # Main orchestrator for the analysis pipeline.

    def __init__(
        self,
        timeout: float = 5.0,
        verbose: bool = False,
        quiet: bool = False,
        threads: int = 50,
        use_rdap: bool = True,
        use_ct: bool = False,
        nameservers: Optional[List[str]] = None,
        wordlist: Optional[List[str]] = None,
        max_candidates: int = 25,
        use_colors: Optional[bool] = None,
    ):
        self.timeout = timeout
        self.verbose = verbose
        self.quiet = quiet
        self.use_rdap = use_rdap
        self.threads = threads
        self.logger = setup_logging(verbose)

        self.validator = TargetValidator(timeout=timeout)
        self.scanner = PortScanner(timeout=min(timeout, 3.0), max_workers=threads)
        self.proxy_detector = ProxyDetector(timeout=timeout, threads=min(threads, 10))
        self.dns_analyzer = DNSAnalyzer(timeout=timeout, nameservers=nameservers, threads=threads,
                                        wordlist=wordlist, use_ct=use_ct)
        self.correlator = CrossPortCorrelator()
        self.inference = InferenceEngine(timeout=timeout, threads=min(threads, 12), max_candidates=max_candidates)
        self.scorer = ConfidenceScorer()
        self.formatter = ResultFormatter(use_colors=use_colors, verbose=verbose)

    def progress(self, msg: str) -> None:
        if not self.quiet:
            print(f"[*] {msg}", file=sys.stderr, flush=True)

    @staticmethod
    def _dedupe_candidates(candidates: List[OriginCandidate]) -> List[OriginCandidate]:
        by_ip: Dict[str, OriginCandidate] = {}
        for c in candidates:
            if c.ip not in by_ip:
                by_ip[c.ip] = c
                continue
            existing = by_ip[c.ip]
            existing.confidence_score = max(existing.confidence_score, c.confidence_score)
            reasons = [r.strip() for r in (existing.reasoning or "").split(";") if r.strip()]
            for r in (c.reasoning or "").split(";"):
                if r.strip() and r.strip() not in reasons:
                    reasons.append(r.strip())
            existing.reasoning = "; ".join(reasons)
            existing.source_ports = sorted(set(existing.source_ports + c.source_ports))
            existing.evidence = merge_evidence(existing.evidence, c.evidence)
        return list(by_ip.values())

    def analyze(
        self,
        target: str,
        extended_scan: bool = False,
        ports: Optional[List[int]] = None,
        skip_inference: bool = False,
    ) -> AnalysisReport:
        started = time.monotonic()
        report = AnalysisReport(target=target)
        evidence: List[Evidence] = []

        # Phase 1: validation
        self.progress(f"Validating {target}")
        validation = self.validator.validate(target)
        report.target = validation.original_target
        report.target_ip = validation.target_ip
        report.target_type = validation.target_type
        report.all_ips = validation.all_resolved_ips
        report.reachable = validation.is_valid and validation.is_reachable
        report.error = validation.error_message
        evidence.extend(validation.evidence)
        if not report.reachable:
            report.evidence = evidence
            report.duration_s = time.monotonic() - started
            return report

        target_ip = validation.target_ip
        domain = report.target if validation.target_type == "domain" else None
        report.domain = domain

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            # DNS analysis runs while the port scan and proxy detection work
            dns_future = pool.submit(self.dns_analyzer.analyze, domain, target_ip) if domain else None
            if domain:
                self.progress(f"DNS analysis of {domain} ({len(self.dns_analyzer.wordlist)} names"
                              f"{' + CT logs' if self.dns_analyzer.use_ct else ''}) running in background")

            # Phase 2: port scan
            port_list = ports or (self.scanner.EXTENDED_PORTS if extended_scan else self.scanner.COMMON_PORTS)
            self.progress(f"Scanning {len(set(port_list))} TCP ports on {target_ip}")
            scan = self.scanner.scan(target_ip, ports=port_list)
            evidence.extend(scan.scan_evidence)
            report.open_ports = scan.open_ports
            report.filtered_ports = len(scan.filtered_ports)

            # Phase 3: proxy / CDN detection
            proxy_results = {}
            if scan.open_ports:
                self.progress(f"Fingerprinting {len(scan.open_ports)} open port(s)")
                proxy_results = self.proxy_detector.detect_all_ports(target_ip, scan.open_ports, host_header=domain)
                for res in proxy_results.values():
                    evidence.extend(res.evidence)
            report.proxy_results = proxy_results

            dns_result: Optional[DNSAnalysisResult] = None
            if dns_future:
                self.progress("Waiting for DNS analysis")
                dns_result = dns_future.result()
                evidence.extend(dns_result.evidence)
                report.dns = dns_result

        # Phase 4: correlation
        correlation = self.correlator.correlate(
            target_ip, scan.open_ports, proxy_results,
            domain_behind_cdn=dns_result.cdn_via_cname if dns_result else None,
        )
        evidence.extend(correlation.evidence)
        report.target_verdict = correlation.target_verdict
        report.inconsistencies = correlation.inconsistencies

        candidates: List[OriginCandidate] = list(correlation.origin_candidates)
        if dns_result:
            for ip in dns_result.origin_candidates:
                sources = dns_result.candidate_sources.get(ip, [])
                cand = OriginCandidate(ip=ip, confidence_score=dns_prior(sources), reasoning="; ".join(sources))
                cand.evidence = [e for e in dns_result.evidence if e.mentions_ip(ip)]
                candidates.append(cand)
        candidates = self._dedupe_candidates(candidates)

        # Phase 5: enrichment (CDN ranges, ASN, RDAP)
        if candidates:
            self.progress(f"Enriching {len(candidates)} candidate(s) with IP intelligence")
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(candidates))) as pool:
                futures = {pool.submit(enrich_candidate, c, self.timeout, self.use_rdap): c for c in candidates}
                for fut in concurrent.futures.as_completed(futures):
                    c = futures[fut]
                    try:
                        ev = fut.result()
                    except Exception as exc:  # enrichment must never break the run
                        self.logger.debug("Enrichment failed for %s: %s", c.ip, exc)
                        continue
                    c.evidence = merge_evidence(c.evidence, ev)
                    evidence.extend(ev)

        # Phase 6: origin validation (Host/SNI)
        if domain and not skip_inference:
            to_validate = [c for c in candidates if not c.is_cdn_edge]
            if to_validate:
                self.progress(f"Validating {len(to_validate)} candidate(s) with Host/SNI requests")
                inference = self.inference.analyze(report.target, target_ip, domain, to_validate)
                evidence.extend(inference.evidence)
                report.validations = inference.validations
                report.baseline = inference.baseline
                report.notes.extend(inference.analysis_notes)

        # Phase 7: attach global evidence that names each candidate exactly
        for c in candidates:
            related = [e for e in evidence if e.mentions_ip(c.ip)]
            c.evidence = merge_evidence(c.evidence, related)

        # Phase 8: scoring
        report.candidates = self.scorer.score_candidates(candidates)
        report.evidence = merge_evidence([], evidence)
        report.duration_s = time.monotonic() - started
        return report


def load_wordlist(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="trueorigin",
        description="TrueOrigin - Origin IP Discovery & Proxy Analysis Tool",
        epilog="For authorized security testing only. Docs: README.md and docs/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="Domain, IP address or URL to analyze")

    scan = p.add_argument_group("scanning")
    scan.add_argument("-e", "--extended", action="store_true", help="Extended port list (more ports, slower)")
    scan.add_argument("-p", "--ports", type=parse_ports, help="Custom ports, e.g. 80,443,8000-8100")
    scan.add_argument("-t", "--timeout", type=float, default=5.0, help="Network timeout in seconds (default: 5)")
    scan.add_argument("--threads", type=int, default=50, help="Max concurrent workers (default: 50)")

    disc = p.add_argument_group("discovery")
    disc.add_argument("--ct", action="store_true", help="Query Certificate Transparency logs (crt.sh) for subdomains")
    disc.add_argument("-w", "--wordlist", help="Extra subdomain wordlist file (one label per line)")
    disc.add_argument("--resolver", help="DNS server(s) to use, comma-separated (default: system)")
    disc.add_argument("--no-rdap", action="store_true", help="Skip RDAP lookups (ASN via DNS is still used)")
    disc.add_argument("--skip-inference", "--no-validate", dest="skip_inference", action="store_true",
                      help="Skip Host/SNI origin validation")
    disc.add_argument("--max-candidates", type=int, default=25, help="Max candidates to validate (default: 25)")

    out = p.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="Print the report as JSON")
    out.add_argument("-o", "--output", help="Also write the report to a file (.json, .md or .txt)")
    out.add_argument("-v", "--verbose", action="store_true", help="Show all evidence, candidates and debug logs")
    out.add_argument("-q", "--quiet", action="store_true", help="No progress messages")
    out.add_argument("--no-color", action="store_true", help="Disable colored output")
    p.add_argument("--version", action="version", version=f"TrueOrigin {__version__}")
    return p


def main() -> None:
    args = build_parser().parse_args()

    wordlist = None
    if args.wordlist:
        try:
            wordlist = load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"[!] Cannot read wordlist: {exc}", file=sys.stderr)
            sys.exit(2)

    if not args.json and not args.quiet:
        print("\n" + "=" * 64, file=sys.stderr)
        print("  AUTHORIZED USE ONLY - test only systems you own or have", file=sys.stderr)
        print("  explicit written permission to test.", file=sys.stderr)
        print("=" * 64 + "\n", file=sys.stderr)

    try:
        tool = TrueOrigin(
            timeout=args.timeout,
            verbose=args.verbose,
            quiet=args.quiet or args.json,
            threads=max(1, args.threads),
            use_rdap=not args.no_rdap,
            use_ct=args.ct,
            nameservers=[s.strip() for s in args.resolver.split(",")] if args.resolver else None,
            wordlist=wordlist,
            max_candidates=args.max_candidates,
            use_colors=False if args.no_color else None,
        )
        report = tool.analyze(
            args.target,
            extended_scan=args.extended,
            ports=args.ports,
            skip_inference=args.skip_inference,
        )
        report.options = {
            "extended": args.extended, "ports": args.ports, "ct": args.ct,
            "rdap": not args.no_rdap, "validation": not args.skip_inference,
        }

        if args.json:
            print(tool.formatter.to_json(report))
        else:
            print(tool.formatter.render_text(report))

        if args.output:
            ext = os.path.splitext(args.output)[1].lower()
            if ext == ".md":
                content = tool.formatter.to_markdown(report)
            elif ext == ".json":
                content = tool.formatter.to_json(report)
            else:
                plain = ResultFormatter(use_colors=False, verbose=True)
                content = plain.render_text(report)
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(content)
            if not args.quiet:
                print(f"[*] Report written to {args.output}", file=sys.stderr)

        sys.exit(0 if report.reachable else 1)

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        logging.error("Unexpected error: %s", exc)
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
