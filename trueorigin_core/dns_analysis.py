# DNS analysis module
# Record analysis (A/AAAA/CNAME/NS/MX/TXT/SPF), wildcard-aware subdomain
# enumeration, optional Certificate Transparency discovery and reverse lookups.

import ipaddress
import json
import logging
import random
import re
import socket
import string
import urllib.error
import urllib.request
import concurrent.futures
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field

from .dnsclient import DNSClient, DNSError
from .utils import (
    Evidence, EvidenceType, is_valid_ip, is_private_ip, cdn_provider_for_ip,
    dedupe, USER_AGENT, NEUTRAL, CONTRADICTS,
)

log = logging.getLogger("TrueOrigin")


@dataclass
class DNSAnalysisResult:
    target: str
    forward_ips: List[str] = field(default_factory=list)
    ipv6_ips: List[str] = field(default_factory=list)
    cname_chain: List[str] = field(default_factory=list)
    cdn_via_cname: Optional[str] = None
    reverse_names: Dict[str, List[str]] = field(default_factory=dict)
    ns_records: List[str] = field(default_factory=list)
    dns_provider: Optional[str] = None
    mx_records: List[Dict[str, object]] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    spf_record: Optional[str] = None
    spf_ips: List[str] = field(default_factory=list)
    spf_networks: List[str] = field(default_factory=list)
    wildcard_ips: List[str] = field(default_factory=list)
    subdomains: Dict[str, List[str]] = field(default_factory=dict)
    ct_subdomains: List[str] = field(default_factory=list)
    origin_candidates: List[str] = field(default_factory=list)
    candidate_sources: Dict[str, List[str]] = field(default_factory=dict)
    evidence: List[Evidence] = field(default_factory=list)

    def add_candidate(self, ip: str, source: str) -> None:
        if ip not in self.origin_candidates:
            self.origin_candidates.append(ip)
        srcs = self.candidate_sources.setdefault(ip, [])
        if source not in srcs:
            srcs.append(source)

    def to_dict(self) -> Dict[str, object]:
        return {
            "forward_ips": self.forward_ips,
            "ipv6_ips": self.ipv6_ips,
            "cname_chain": self.cname_chain,
            "cdn_via_cname": self.cdn_via_cname,
            "reverse_names": self.reverse_names,
            "ns_records": self.ns_records,
            "dns_provider": self.dns_provider,
            "mx_records": self.mx_records,
            "spf_record": self.spf_record,
            "spf_ips": self.spf_ips,
            "spf_networks": self.spf_networks,
            "wildcard_ips": self.wildcard_ips,
            "subdomains": self.subdomains,
            "ct_subdomains_found": len(self.ct_subdomains),
            "candidate_sources": self.candidate_sources,
        }


class DNSAnalyzer:
    # DNS-based origin discovery.

    ORIGIN_SUBDOMAINS = [
        # Explicit origin / bypass names
        'direct', 'direct-connect', 'origin', 'origin-www', 'www-origin', 'origin1',
        'backend', 'back', 'server', 'server1', 'srv', 'host', 'real', 'realip',
        'ip', 'bypass', 'nocdn', 'no-cdn', 'cdn-origin', 'lb', 'loadbalancer',
        # Legacy / non-production
        'www2', 'www3', 'old', 'legacy', 'new', 'beta', 'dev', 'develop', 'staging',
        'stage', 'stg', 'test', 'testing', 'qa', 'uat', 'demo', 'preprod', 'sandbox',
        'v1', 'v2', 'app', 'web', 'web1', 'web2',
        # Services frequently left outside the CDN
        'api', 'api2', 'admin', 'administrator', 'cpanel', 'whm', 'plesk', 'webmin',
        'panel', 'portal', 'secure', 'login', 'auth', 'sso', 'dashboard',
        'ftp', 'sftp', 'ssh', 'vpn', 'rdp', 'remote', 'internal', 'intranet',
        'git', 'gitlab', 'jenkins', 'ci', 'jira', 'confluence', 'monitor', 'status',
        'grafana', 'kibana', 'db', 'mysql', 'phpmyadmin', 'backup', 'files',
        'upload', 'uploads', 'static', 'assets', 'media', 'img', 'images',
        'blog', 'shop', 'store', 'forum', 'support', 'help', 'docs',
        # Mail infrastructure (classic origin leak)
        'mail', 'mail2', 'smtp', 'smtp1', 'mx', 'mx1', 'mx2', 'webmail', 'email',
        'pop', 'pop3', 'imap', 'autodiscover', 'autoconfig', 'owa', 'exchange',
        # Name servers
        'ns', 'ns1', 'ns2', 'ns3', 'dns', 'dns1', 'dns2',
    ]

    # Hostname patterns of CDN / edge infrastructure (CNAME targets, PTRs)
    CDN_HOST_PATTERNS: List[Tuple[str, str]] = [
        (r'\.cloudflare\.(?:net|com)$|cdn\.cloudflare\.net$', 'cloudflare'),
        (r'\.cloudfront\.net$', 'cloudfront'),
        (r'\.akamai(?:edge|zed|technologies|hd)?\.net$|\.edgekey\.net$|\.edgesuite\.net$|\.akamai\.net$', 'akamai'),
        (r'\.fastly(?:lb)?\.net$|\.fastly\.com$', 'fastly'),
        (r'\.azureedge\.net$|\.azurefd\.net$|\.trafficmanager\.net$|\.msecnd\.net$', 'azure'),
        (r'\.incapdns\.net$|\.impervadns\.net$', 'imperva'),
        (r'\.sucuri\.net$|\.sucuridns\.com$', 'sucuri'),
        (r'\.stackpathdns\.com$|\.stackpathcdn\.com$|\.netdna-cdn\.com$|\.hwcdn\.net$', 'stackpath'),
        (r'\.edgecastcdn\.net$|\.systemcdn\.net$|\.edgio\.net$', 'edgecast'),
        (r'\.b-cdn\.net$', 'bunnycdn'),
        (r'\.cdn77\.(?:org|net)$', 'cdn77'),
        (r'\.ddos-guard\.net$', 'ddos-guard'),
        (r'\.googleusercontent\.com$|\.ghs\.googlehosted\.com$', 'google'),
        (r'\.vercel-dns\.com$|\.netlify\.(?:app|com)$|\.github\.io$|\.herokudns\.com$', 'paas'),
    ]

    PTR_CDN_PATTERNS = [r'cloudflare', r'akamai', r'fastly', r'cloudfront', r'edgecast',
                        r'incapsula', r'sucuri', r'\bcdn\b', r'\bedge\b']

    DNS_PROVIDERS = {
        'cloudflare': 'ns.cloudflare.com',
        'aws_route53': 'awsdns',
        'azure': 'azure-dns',
        'google': 'googledomains.com',
        'akamai': 'akam.net',
        'imperva': 'incapdns',
        'ns1': 'nsone.net',
        'dnsmadeeasy': 'dnsmadeeasy',
    }

    # MX hosts run by third-party mail providers: never an origin
    THIRD_PARTY_MAIL = [
        'google.com', 'googlemail.com', 'outlook.com', 'office365.us', 'protection.outlook.com',
        'pphosted.com', 'mimecast.com', 'zoho.', 'messagingengine.com', 'mailgun.org',
        'sendgrid.net', 'amazonaws.com', 'secureserver.net', 'yandex.', 'icloud.com',
        'protonmail.ch', 'barracudanetworks.com', 'mailcontrol.com', 'hornetsecurity.com',
        'ovh.net', 'ionos.', 'one.com', 'zoho.eu', 'emailsrvr.com',
    ]

    def __init__(
        self,
        timeout: float = 5.0,
        nameservers: Optional[List[str]] = None,
        threads: int = 30,
        wordlist: Optional[List[str]] = None,
        use_ct: bool = False,
        max_ct_hosts: int = 300,
    ):
        self.timeout = timeout
        self.threads = max(1, threads)
        self.client = DNSClient(nameservers=nameservers, timeout=min(timeout, 3.0))
        self.wordlist = dedupe(self.ORIGIN_SUBDOMAINS + [w.strip().lower() for w in (wordlist or []) if w.strip()])
        self.use_ct = use_ct
        self.max_ct_hosts = max_ct_hosts
        self._dns_client_ok = True

    # ------------------------------------------------------------------ API

    def analyze(self, target: str, resolved_ip: Optional[str] = None) -> DNSAnalysisResult:
        result = DNSAnalysisResult(target=target)

        if is_valid_ip(target):
            result.forward_ips = [target]
            self._reverse_lookup(target, result)
            return result

        self._forward_lookup(target, result)
        if resolved_ip and resolved_ip not in result.forward_ips:
            result.forward_ips.append(resolved_ip)
        self._analyze_ns_records(target, result)
        self._analyze_txt_records(target, result)
        self._analyze_mail_records(target, result)
        self._detect_wildcard(target, result)
        self._analyze_subdomains(target, result)

        for ip in result.forward_ips[:4]:
            self._reverse_lookup(ip, result)

        self._summarize(result)
        return result

    def quick_origin_check(self, domain: str) -> List[str]:
        # Fast check of the names that most often expose the origin
        base = set(self._resolve(domain)[0])
        wildcard = set(self._resolve(self._random_label() + "." + domain)[0])
        out: List[str] = []
        for sub in ['direct', 'origin', 'mail', 'ftp', 'cpanel', 'webmail', 'dev', 'staging']:
            ips, _ = self._resolve(f"{sub}.{domain}")
            for ip in ips:
                if ip not in base and ip not in wildcard and ip not in out and not is_private_ip(ip):
                    out.append(ip)
        return out

    # ------------------------------------------------------------ resolving

    def _resolve(self, host: str) -> Tuple[List[str], List[str]]:
        # Returns (ipv4 addresses, cname chain). Falls back to the system
        # resolver if raw DNS queries are blocked on this network.
        if self._dns_client_ok:
            try:
                resp = self.client.query(host, 1)
                answers = resp["answers"]  # type: ignore[index]
                ips = [a["value"] for a in answers if a["type"] == 1]
                cnames = [str(a["value"]).rstrip(".").lower() for a in answers if a["type"] == 5]
                return dedupe(ips), cnames
            except DNSError as exc:
                log.debug("Raw DNS failed for %s (%s); using system resolver", host, exc)
        try:
            infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            return dedupe(i[4][0] for i in infos), []
        except (socket.gaierror, UnicodeError, OSError):
            return [], []

    def _resolve_many(self, hosts: List[str]) -> Dict[str, Tuple[List[str], List[str]]]:
        out: Dict[str, Tuple[List[str], List[str]]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self._resolve, h): h for h in hosts}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    out[futures[fut]] = fut.result()
                except Exception:
                    out[futures[fut]] = ([], [])
        return out

    @staticmethod
    def _random_label() -> str:
        return "to-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=16))

    def cdn_for_hostname(self, hostname: str) -> Optional[str]:
        h = hostname.lower().rstrip(".")
        for pattern, provider in self.CDN_HOST_PATTERNS:
            if re.search(pattern, h):
                return provider
        return None

    # -------------------------------------------------------------- records

    def _forward_lookup(self, domain: str, result: DNSAnalysisResult) -> None:
        ips, cnames = self._resolve(domain)
        if not ips and self._dns_client_ok:
            # Probe whether raw DNS works at all on this network
            try:
                self.client.query("example.com", 1)
            except DNSError:
                self._dns_client_ok = False
                result.evidence.append(Evidence(
                    source="DNS Client",
                    finding="Raw DNS queries are blocked; using system resolver (MX/TXT/NS analysis disabled)",
                    evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
                ))
                ips, cnames = self._resolve(domain)

        result.forward_ips = ips
        result.cname_chain = cnames

        if self._dns_client_ok:
            try:
                result.ipv6_ips = self.client.query_aaaa(domain)
            except DNSError:
                pass

        if ips:
            result.evidence.append(Evidence(
                source="Forward DNS",
                finding=f"{domain} resolves to {len(ips)} IPv4 address(es): {', '.join(ips[:6])}",
                evidence_type=EvidenceType.CONFIRMED, raw_data=ips, polarity=NEUTRAL,
            ))
        else:
            result.evidence.append(Evidence(
                source="Forward DNS", finding=f"Forward lookup for {domain} returned no A records",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))

        for cname in cnames:
            provider = self.cdn_for_hostname(cname)
            if provider:
                result.cdn_via_cname = result.cdn_via_cname or provider
                result.evidence.append(Evidence(
                    source="CNAME Analysis",
                    finding=f"{domain} is a CNAME to {cname} ({provider} edge)",
                    evidence_type=EvidenceType.CONFIRMED, raw_data=cnames, polarity=CONTRADICTS,
                ))
        if cnames and not result.cdn_via_cname:
            result.evidence.append(Evidence(
                source="CNAME Analysis",
                finding=f"CNAME chain: {' -> '.join([domain] + cnames)}",
                evidence_type=EvidenceType.CONFIRMED, raw_data=cnames, polarity=NEUTRAL,
            ))

        for ip in ips:
            provider = cdn_provider_for_ip(ip)
            if provider:
                result.evidence.append(Evidence(
                    source="CDN Range Check",
                    finding=f"Resolved IP {ip} belongs to {provider} edge network",
                    evidence_type=EvidenceType.CONFIRMED, polarity=CONTRADICTS,
                ))

    def _analyze_ns_records(self, domain: str, result: DNSAnalysisResult) -> None:
        if not self._dns_client_ok:
            return
        zone = domain
        for _ in range(3):  # walk up to the zone apex (www.example.com -> example.com)
            try:
                ns = self.client.query_ns(zone)
            except DNSError:
                ns = []
            if ns or zone.count(".") <= 1:
                break
            zone = zone.split(".", 1)[1]
        result.ns_records = ns
        if not ns:
            return
        joined = " ".join(ns)
        for provider, marker in self.DNS_PROVIDERS.items():
            if marker in joined:
                result.dns_provider = provider
                break
        result.evidence.append(Evidence(
            source="NS Records",
            finding=f"Zone {zone} is served by {', '.join(ns[:4])}"
                    + (f" (DNS provider: {result.dns_provider})" if result.dns_provider else ""),
            evidence_type=EvidenceType.CONFIRMED, raw_data=ns, polarity=NEUTRAL,
        ))

    def _analyze_txt_records(self, domain: str, result: DNSAnalysisResult) -> None:
        if not self._dns_client_ok:
            return
        try:
            txt = self.client.query_txt(domain)
        except DNSError:
            return
        result.txt_records = txt
        spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
        if not spf:
            return
        result.spf_record = spf
        self._parse_spf(domain, spf, result)

    def _parse_spf(self, domain: str, spf: str, result: DNSAnalysisResult) -> None:
        for token in spf.split()[1:]:
            mech = token.lstrip("+~-?").lower()
            if mech.startswith("ip4:"):
                value = mech[4:]
                try:
                    net = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    continue
                if net.prefixlen >= 30:
                    for host in (net.hosts() if net.prefixlen < 32 else [net.network_address]):
                        ip = str(host)
                        if is_private_ip(ip):
                            continue
                        result.spf_ips.append(ip)
                        self._consider_candidate(ip, f"SPF ip4:{value}", result)
                else:
                    result.spf_networks.append(str(net))
            elif mech in ("a", "mx") or mech.startswith(("a:", "mx:")):
                kind, _, host = mech.partition(":")
                host = host or domain
                if kind == "a":
                    for ip in self._resolve(host)[0]:
                        result.spf_ips.append(ip)
                        self._consider_candidate(ip, f"SPF a:{host}", result)

        if result.spf_ips or result.spf_networks:
            result.evidence.append(Evidence(
                source="SPF Analysis",
                finding=(f"SPF authorizes {len(result.spf_ips)} specific host(s)"
                         + (f": {', '.join(result.spf_ips[:5])}" if result.spf_ips else "")
                         + (f" and networks {', '.join(result.spf_networks[:5])}" if result.spf_networks else "")),
                evidence_type=EvidenceType.MODERATE,
                raw_data={"spf": result.spf_record, "ips": result.spf_ips, "networks": result.spf_networks},
                polarity=NEUTRAL,
            ))

    def _analyze_mail_records(self, domain: str, result: DNSAnalysisResult) -> None:
        if not self._dns_client_ok:
            return
        try:
            mx = self.client.query_mx(domain)
        except DNSError:
            mx = []
        for pref, host in mx:
            if not host:
                result.evidence.append(Evidence(
                    source="MX Records", finding=f"{domain} publishes a null MX (does not receive mail)",
                    evidence_type=EvidenceType.CONFIRMED, polarity=NEUTRAL,
                ))
                continue
            third_party = any(tp in host for tp in self.THIRD_PARTY_MAIL)
            ips = self._resolve(host)[0] if host else []
            result.mx_records.append({"preference": pref, "host": host, "ips": ips, "third_party": third_party})
            if third_party:
                result.evidence.append(Evidence(
                    source="MX Records",
                    finding=f"MX {host} is a third-party mail provider (not an origin)",
                    evidence_type=EvidenceType.CONFIRMED, polarity=NEUTRAL,
                ))
                continue
            for ip in ips:
                self._consider_candidate(ip, f"MX {host}", result)

    def _detect_wildcard(self, domain: str, result: DNSAnalysisResult) -> None:
        wildcard: Set[str] = set()
        for _ in range(2):
            wildcard.update(self._resolve(f"{self._random_label()}.{domain}")[0])
        result.wildcard_ips = sorted(wildcard)
        if wildcard:
            result.evidence.append(Evidence(
                source="Wildcard DNS",
                finding=(f"Wildcard DNS detected for *.{domain} -> {', '.join(result.wildcard_ips)}; "
                         f"subdomains resolving there are ignored"),
                evidence_type=EvidenceType.CONFIRMED, polarity=NEUTRAL,
            ))

    def _analyze_subdomains(self, domain: str, result: DNSAnalysisResult) -> None:
        hosts = [f"{w}.{domain}" for w in self.wordlist]

        if self.use_ct:
            ct_hosts = self._ct_subdomains(domain, result)
            result.ct_subdomains = ct_hosts
            hosts = dedupe(hosts + ct_hosts[: self.max_ct_hosts])

        resolved = self._resolve_many(hosts)
        base_ips = set(result.forward_ips)
        wildcard = set(result.wildcard_ips)

        for fqdn in sorted(resolved):
            ips, cnames = resolved[fqdn]
            if not ips:
                continue
            if wildcard and set(ips) <= wildcard:
                continue
            result.subdomains[fqdn] = ips

            cname_cdn = next((p for p in (self.cdn_for_hostname(c) for c in cnames) if p), None)
            for ip in ips:
                if ip in base_ips:
                    continue
                if cname_cdn:
                    result.evidence.append(Evidence(
                        source="Subdomain Enumeration",
                        finding=f"{fqdn} -> {ip} is served through {cname_cdn} (CNAME), not an origin",
                        evidence_type=EvidenceType.MODERATE, polarity=CONTRADICTS,
                    ))
                    continue
                self._consider_candidate(ip, f"subdomain {fqdn}", result)

    def _consider_candidate(self, ip: str, source: str, result: DNSAnalysisResult) -> None:
        if not is_valid_ip(ip) or is_private_ip(ip) or ip in result.forward_ips:
            return
        provider = cdn_provider_for_ip(ip)
        if provider:
            result.evidence.append(Evidence(
                source="DNS Discovery",
                finding=f"{source} points to {ip}, a {provider} edge IP (not an origin)",
                evidence_type=EvidenceType.CONFIRMED, polarity=CONTRADICTS,
            ))
            return
        result.add_candidate(ip, source)
        result.evidence.append(Evidence(
            source="DNS Discovery",
            finding=f"{source} resolves to non-CDN IP {ip}",
            evidence_type=EvidenceType.STRONG,
            raw_data={"source": source, "ip": ip},
        ))

    def _ct_subdomains(self, domain: str, result: DNSAnalysisResult) -> List[str]:
        # Passive discovery through Certificate Transparency logs (crt.sh)
        url = f"https://crt.sh/?q=%25.{urllib.request.quote(domain)}&output=json"
        names: Set[str] = set()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=max(self.timeout, 20)) as resp:
                data = json.loads(resp.read(20 * 1024 * 1024).decode("utf-8", errors="replace"))
            for entry in data:
                for name in str(entry.get("name_value", "")).split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith("." + domain) and re.match(r"^[a-z0-9.-]+$", name):
                        names.add(name)
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            result.evidence.append(Evidence(
                source="Certificate Transparency",
                finding=f"crt.sh query failed: {exc}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return []

        result.evidence.append(Evidence(
            source="Certificate Transparency",
            finding=f"CT logs list {len(names)} unique hostname(s) under {domain}",
            evidence_type=EvidenceType.CONFIRMED, polarity=NEUTRAL,
        ))
        return sorted(names)

    def _reverse_lookup(self, ip: str, result: DNSAnalysisResult) -> None:
        try:
            hostname, aliases, _ = socket.gethostbyaddr(ip)
        except (socket.herror, socket.gaierror, OSError):
            result.evidence.append(Evidence(
                source="Reverse DNS", finding=f"No PTR record for {ip}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return

        result.reverse_names.setdefault(ip, []).extend(dedupe([hostname] + list(aliases)))
        is_cdn = any(re.search(p, hostname, re.IGNORECASE) for p in self.PTR_CDN_PATTERNS)
        result.evidence.append(Evidence(
            source="Reverse DNS",
            finding=(f"IP {ip} has CDN-related PTR: {hostname}" if is_cdn
                     else f"IP {ip} PTR record: {hostname}"),
            evidence_type=EvidenceType.STRONG if is_cdn else EvidenceType.CONFIRMED,
            polarity=CONTRADICTS if is_cdn else NEUTRAL,
        ))

    def _summarize(self, result: DNSAnalysisResult) -> None:
        if result.origin_candidates:
            result.evidence.append(Evidence(
                source="DNS Origin Discovery",
                finding=f"Identified {len(result.origin_candidates)} potential origin IP(s) via DNS",
                evidence_type=EvidenceType.MODERATE, raw_data=result.candidate_sources, polarity=NEUTRAL,
            ))
