# Shared utilities for TrueOrigin
# Common functions for networking, logging, and data handling.

import socket
import logging
import re
import ipaddress
import json
import urllib.request
import urllib.error
from typing import Optional, Tuple, List, Dict, Any, Iterable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

from . import __version__

USER_AGENT = f"TrueOrigin/{__version__} (authorized security testing)"


class EvidenceType(Enum):
    CONFIRMED = "confirmed"   # Direct, verifiable evidence
    STRONG = "strong"         # High-confidence inference
    MODERATE = "moderate"     # Reasonable inference with caveats
    WEAK = "weak"             # Indicator only, requires corroboration


# Polarity of a piece of evidence with respect to "this IP is the origin".
SUPPORTS = 1       # points towards origin
NEUTRAL = 0        # informational only
CONTRADICTS = -1   # points towards CDN/edge (not origin)


@dataclass
class Evidence:
    source: str
    finding: str
    evidence_type: EvidenceType
    raw_data: Optional[Any] = None
    timestamp: datetime = field(default_factory=datetime.now)
    polarity: int = SUPPORTS

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "finding": self.finding,
            "type": self.evidence_type.value,
            "polarity": {SUPPORTS: "supports", NEUTRAL: "neutral", CONTRADICTS: "contradicts"}.get(self.polarity),
            "raw_data": to_jsonable(self.raw_data),
            "timestamp": self.timestamp.isoformat(),
        }

    def mentions_ip(self, ip: str) -> bool:
        return text_mentions_ip(f"{self.finding} {json_dumps_safe(self.raw_data)}", ip)


@dataclass
class PortInfo:
    port: int
    state: str
    service: Optional[str] = None
    banner: Optional[str] = None
    is_proxied: Optional[bool] = None
    proxy_provider: Optional[str] = None
    evidence: List[Evidence] = field(default_factory=list)


@dataclass
class OriginCandidate:
    ip: str
    confidence_score: float
    evidence: List[Evidence] = field(default_factory=list)
    source_ports: List[int] = field(default_factory=list)
    reasoning: str = ""

    # Enrichment fields
    asn: Optional[str] = None
    org: Optional[str] = None
    network_name: Optional[str] = None
    country: Optional[str] = None
    is_cdn_edge: bool = False
    provider_hint: Optional[str] = None


def to_jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    return str(value)


def json_dumps_safe(value: Any) -> str:
    if value is None:
        return ""
    try:
        return json.dumps(to_jsonable(value))
    except (TypeError, ValueError):
        return str(value)


def setup_logging(verbose: bool = False) -> logging.Logger:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    return logging.getLogger("TrueOrigin")


def is_valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    pattern = r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
    return bool(re.match(pattern, domain))


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False


def normalize_target(target: str) -> str:
    # Accept URLs and host:port as input, keep only the host part.
    t = (target or "").strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    if t.startswith("[") and "]" in t:
        return t[1:t.index("]")]
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.rstrip(".")


def resolve_domain(domain: str) -> Optional[str]:
    try:
        return socket.gethostbyname(domain)
    except (socket.gaierror, UnicodeError):
        return None


def get_all_ips_for_domain(domain: str) -> List[str]:
    # Resolve domain to all IPv4 addresses via system resolver
    if not domain or not is_valid_domain(domain):
        return []
    try:
        infos = socket.getaddrinfo(domain, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return []
    return dedupe([info[4][0] for info in infos if info[4] and is_valid_ip(info[4][0])])


def resolve_target(target: str) -> Tuple[Optional[str], Optional[str]]:
    # Returns (resolved_ip, target_type) where target_type is "ip" or "domain"
    if not target:
        return None, None
    if is_valid_ip(target):
        return target, "ip"
    if is_valid_domain(target):
        ip = resolve_domain(target)
        return (ip, "domain") if ip else (None, "domain")
    return None, None


_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")


def extract_ip_from_text(text: str) -> List[str]:
    return [ip for ip in _IPV4_RE.findall(text or "") if is_valid_ip(ip)]


def text_mentions_ip(text: str, ip: str) -> bool:
    # Exact match: "1.2.3.4" must not match "1.2.3.45" or "11.2.3.4"
    if not text or not ip:
        return False
    pattern = r"(?<![\w.:])" + re.escape(ip) + r"(?![\w:]|\.\d)"
    return re.search(pattern, text) is not None


def is_private_ip(ip: str) -> bool:
    # True for anything that is not a globally routable address
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def dedupe(items: Iterable[Any]) -> List[Any]:
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def get_ip_info(ip: str) -> Dict[str, Any]:
    try:
        addr = ipaddress.ip_address(ip)
        return {
            "ip": ip,
            "version": addr.version,
            "is_private": addr.is_private,
            "is_global": addr.is_global,
            "is_loopback": addr.is_loopback,
            "is_reserved": addr.is_reserved,
        }
    except ValueError:
        return {"ip": ip, "error": "Invalid IP"}


# Published edge ranges of the main reverse-proxy CDNs/WAFs (IPv4).
# Lets the tool classify edge IPs offline, without RDAP. Providers update these
# lists occasionally; RDAP/ASN classification is used as a second opinion.
CDN_IP_RANGES: Dict[str, List[str]] = {
    "cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ],
    "fastly": [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
        "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
        "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
        "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
    ],
    "imperva": [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
        "45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18", "107.154.0.0/16",
        "45.60.0.0/16", "45.223.0.0/16",
    ],
    "sucuri": [
        "192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22",
    ],
}

_CDN_NETWORKS = {
    provider: [ipaddress.ip_network(r) for r in ranges]
    for provider, ranges in CDN_IP_RANGES.items()
}


def cdn_provider_for_ip(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for provider, nets in _CDN_NETWORKS.items():
        if any(addr in n for n in nets):
            return provider
    return None


# CDN/edge provider keywords for RDAP/ASN classification
_CDN_KEYWORDS: Dict[str, List[str]] = {
    "cloudflare": ["cloudflare", "as13335", "as209242"],
    "akamai": ["akamai", "as20940", "as16625", "as21342"],
    "fastly": ["fastly", "as54113"],
    "cloudfront": ["cloudfront", "as16509"],
    "google": ["google", "as15169", "as396982"],
    "microsoft": ["microsoft", "azure", "as8075"],
    "stackpath": ["stackpath", "netdna", "highwinds", "as12989", "as20446"],
    "imperva": ["imperva", "incapsula", "as19551"],
    "sucuri": ["sucuri", "as30148"],
    "edgecast": ["edgecast", "edgio", "as15133"],
    "ddos-guard": ["ddos-guard", "as57724"],
}

# ASNs that host both CDN edges and ordinary customer VMs: a match here is
# only a hint, never proof of an edge node.
_MIXED_USE_PROVIDERS = {"cloudfront", "google", "microsoft"}


def _http_get_json(url: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/rdap+json, application/json",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) >= 400:
                return None
            data = resp.read(2 * 1024 * 1024)
        parsed = json.loads(data.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, (dict, list)) else None
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError, ValueError):
        return None


def lookup_asn(ip: str, timeout: float = 3.0) -> Dict[str, Optional[str]]:
    # ASN lookup through Team Cymru's DNS service (no API key, plain DNS)
    from .dnsclient import DNSClient, DNSError

    result: Dict[str, Optional[str]] = {"asn": None, "prefix": None, "as_name": None, "country": None}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return result
    if addr.version != 4:
        return result

    client = DNSClient(timeout=timeout)
    rev = ".".join(reversed(ip.split(".")))
    try:
        txt = client.query_txt(f"{rev}.origin.asn.cymru.com")
        if not txt:
            return result
        # "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
        parts = [p.strip() for p in txt[0].split("|")]
        if parts and parts[0]:
            result["asn"] = parts[0].split()[0]
        if len(parts) > 1:
            result["prefix"] = parts[1]
        if len(parts) > 2:
            result["country"] = parts[2] or None
        if result["asn"]:
            name = client.query_txt(f"AS{result['asn']}.asn.cymru.com")
            if name:
                # "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
                np = [p.strip() for p in name[0].split("|")]
                if len(np) >= 5:
                    result["as_name"] = np[4]
    except (DNSError, OSError):
        pass
    return result


def lookup_rdap(ip: str, timeout: float = 5.0) -> Dict[str, Any]:
    # Lightweight RDAP lookup for IP attribution
    if not is_valid_ip(ip):
        return {"ip": ip, "error": "Invalid IP"}

    raw = _http_get_json(f"https://rdap.org/ip/{ip}", timeout=timeout)
    if not isinstance(raw, dict):
        return {"ip": ip, "error": "RDAP lookup failed"}

    name = raw.get("name") or raw.get("handle") or None
    country = raw.get("country") or None

    # Extract organization from vCard of the registrant/administrative entity
    org = None
    entities = raw.get("entities") or []
    ordered = sorted(entities, key=lambda e: 0 if "registrant" in (e.get("roles") or []) else 1)
    for ent in ordered:
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
                    if isinstance(item[3], str) and item[3].strip():
                        org = item[3].strip()
                        break
        if org:
            break

    cidr = None
    cidrs = raw.get("cidr0_cidrs") or []
    if cidrs and isinstance(cidrs[0], dict):
        c = cidrs[0]
        prefix = c.get("v4prefix") or c.get("v6prefix")
        if prefix and c.get("length") is not None:
            cidr = f"{prefix}/{c['length']}"

    return {
        "ip": ip,
        "org": org,
        "network_name": name,
        "country": country,
        "cidr": cidr,
    }


def classify_edge_provider(*fields: Optional[str]) -> Tuple[bool, Optional[str]]:
    hay = " ".join(str(f or "") for f in fields).lower()
    for provider, keys in _CDN_KEYWORDS.items():
        if any(k in hay for k in keys):
            return True, provider
    return False, None


def enrich_candidate(candidate: "OriginCandidate", timeout: float = 5.0, use_rdap: bool = True) -> List[Evidence]:
    # Enrich a candidate with CDN range, ASN and RDAP data; return evidence
    evidence: List[Evidence] = []
    ip = candidate.ip

    range_provider = cdn_provider_for_ip(ip)
    if range_provider:
        candidate.is_cdn_edge = True
        candidate.provider_hint = range_provider
        evidence.append(Evidence(
            source="CDN Range Check",
            finding=f"IP {ip} is inside the published edge ranges of {range_provider}",
            evidence_type=EvidenceType.CONFIRMED,
            polarity=CONTRADICTS,
        ))

    asn = lookup_asn(ip, timeout=min(timeout, 3.0))
    if asn.get("asn"):
        candidate.asn = f"AS{asn['asn']}"
        candidate.country = candidate.country or asn.get("country")
        if asn.get("as_name"):
            candidate.org = asn["as_name"]

    rdap: Dict[str, Any] = {}
    if use_rdap:
        rdap = lookup_rdap(ip, timeout=timeout)
        if rdap.get("error"):
            evidence.append(Evidence(
                source="RDAP",
                finding=f"RDAP enrichment unavailable for {ip}: {rdap['error']}",
                evidence_type=EvidenceType.WEAK,
                polarity=NEUTRAL,
            ))
        else:
            candidate.org = candidate.org or rdap.get("org")
            candidate.network_name = rdap.get("network_name")
            candidate.country = candidate.country or rdap.get("country")

    if range_provider:
        return evidence

    is_edge, provider = classify_edge_provider(
        candidate.asn, candidate.org, candidate.network_name, rdap.get("org")
    )
    raw = {
        "asn": candidate.asn,
        "org": candidate.org,
        "network": candidate.network_name,
        "country": candidate.country,
    }

    if is_edge and provider in _MIXED_USE_PROVIDERS:
        candidate.provider_hint = provider
        evidence.append(Evidence(
            source="IP Intelligence",
            finding=(f"IP {ip} belongs to {provider}, which hosts both CDN edges and customer "
                     f"servers; cannot tell edge from origin by ownership alone"),
            evidence_type=EvidenceType.WEAK,
            raw_data=raw,
            polarity=NEUTRAL,
        ))
    elif is_edge:
        candidate.is_cdn_edge = True
        candidate.provider_hint = provider
        evidence.append(Evidence(
            source="IP Intelligence",
            finding=f"IP {ip} belongs to a CDN/edge provider ({provider})",
            evidence_type=EvidenceType.STRONG,
            raw_data=raw,
            polarity=CONTRADICTS,
        ))
    elif candidate.asn or candidate.org:
        evidence.append(Evidence(
            source="IP Intelligence",
            finding=f"IP {ip} is non-CDN infrastructure ({candidate.org or candidate.asn}) - potential origin hosting",
            evidence_type=EvidenceType.MODERATE,
            raw_data=raw,
        ))

    return evidence


def safe_socket_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def merge_evidence(existing: List[Evidence], new: Iterable[Evidence]) -> List[Evidence]:
    seen = {(e.source, e.finding) for e in existing}
    merged = list(existing)
    for e in new:
        key = (e.source, e.finding)
        if key not in seen:
            merged.append(e)
            seen.add(key)
    return merged
