# TLS and HTTP fingerprinting module
# Raw HTTP(S) client with explicit Host/SNI control, certificate decoding,
# header collection (including on error responses) and leak detection.

import gzip
import hashlib
import os
import re
import socket
import ssl
import tempfile
import time
import zlib
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .utils import (
    Evidence, EvidenceType, extract_ip_from_text, is_private_ip, USER_AGENT, NEUTRAL,
)


@dataclass
class TLSInfo:
    port: int
    has_tls: bool
    certificate: Optional[Dict[str, Any]] = None
    issuer: Optional[str] = None
    issuer_org: Optional[str] = None
    subject: Optional[str] = None
    subject_cn: Optional[str] = None
    san_domains: List[str] = field(default_factory=list)
    san_ips: List[str] = field(default_factory=list)
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    serial_number: Optional[str] = None
    fingerprint_sha256: Optional[str] = None
    protocol_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    chain_valid: Optional[bool] = None
    self_signed: bool = False
    sni_used: Optional[str] = None
    evidence: List[Evidence] = field(default_factory=list)

    def covers(self, hostname: str) -> bool:
        return hostname_matches(hostname, self.san_domains or ([self.subject_cn] if self.subject_cn else []))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol_version,
            "cipher": self.cipher_suite,
            "issuer": self.issuer,
            "subject": self.subject,
            "san_domains": self.san_domains[:50],
            "san_count": len(self.san_domains),
            "san_ips": self.san_ips,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "sha256": self.fingerprint_sha256,
            "chain_valid": self.chain_valid,
            "self_signed": self.self_signed,
            "sni": self.sni_used,
        }


@dataclass
class HTTPFingerprint:
    port: int
    status_code: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    server: Optional[str] = None
    powered_by: Optional[str] = None
    content_length: Optional[int] = None
    response_time_ms: Optional[float] = None
    cookies: List[str] = field(default_factory=list)
    title: Optional[str] = None
    location: Optional[str] = None
    body_hash: Optional[str] = None
    body_size: int = 0
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "status": self.status_code,
            "server": self.server,
            "powered_by": self.powered_by,
            "title": self.title,
            "location": self.location,
            "response_time_ms": round(self.response_time_ms, 1) if self.response_time_ms else None,
            "body_size": self.body_size,
            "cookies": [c.split("=", 1)[0] for c in self.cookies],
        }


@dataclass
class HTTPResponse:
    status_code: Optional[int]
    headers: Dict[str, str]
    raw_headers: List[Tuple[str, str]]
    body: bytes
    elapsed_ms: float
    tls: Optional[TLSInfo] = None

    @property
    def title(self) -> Optional[str]:
        return extract_title(self.body)

    @property
    def body_hash(self) -> Optional[str]:
        return hashlib.sha256(self.body).hexdigest() if self.body else None


def hostname_matches(hostname: str, patterns: List[str]) -> bool:
    host = (hostname or "").lower().rstrip(".")
    for pat in patterns:
        p = (pat or "").lower().rstrip(".")
        if not p:
            continue
        if p == host:
            return True
        if p.startswith("*.") and host.endswith(p[1:]) and host.count(".") == p.count("."):
            return True
    return False


def extract_title(body: bytes) -> Optional[str]:
    if not body:
        return None
    text = body[:131072].decode("utf-8", errors="ignore")
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    return title[:200] or None


_CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"


def decode_der_certificate(der: bytes) -> Dict[str, Any]:
    # With CERT_NONE, getpeercert() returns {}; decode the DER blob instead.
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if not der or decoder is None:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return decoder(path) or {}
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _x509_name(name: Any) -> Tuple[str, Dict[str, str]]:
    parts: List[str] = []
    attrs: Dict[str, str] = {}
    for rdn in name or []:
        for attr_type, attr_value in rdn:
            parts.append(f"{attr_type}={attr_value}")
            attrs.setdefault(attr_type, attr_value)
    return ", ".join(parts), attrs


def fill_tls_info(info: TLSInfo, der: Optional[bytes], cert: Dict[str, Any]) -> None:
    if der:
        info.fingerprint_sha256 = hashlib.sha256(der).hexdigest()
    if not cert:
        return
    info.certificate = cert
    info.issuer, issuer_attrs = _x509_name(cert.get("issuer"))
    info.subject, subject_attrs = _x509_name(cert.get("subject"))
    info.issuer_org = issuer_attrs.get("organizationName") or issuer_attrs.get("commonName")
    info.subject_cn = subject_attrs.get("commonName")
    info.self_signed = bool(info.issuer and info.issuer == info.subject)
    for key, attr in (("notBefore", "not_before"), ("notAfter", "not_after")):
        if key in cert:
            try:
                setattr(info, attr, datetime.strptime(cert[key], _CERT_DATE_FMT))
            except ValueError:
                pass
    for san_type, san_value in cert.get("subjectAltName", ()):
        if san_type == "DNS":
            info.san_domains.append(san_value.lower())
        elif san_type == "IP Address":
            info.san_ips.append(san_value.strip())
    info.serial_number = str(cert.get("serialNumber", "")) or None


def http_request(
    host: str,
    port: int,
    use_https: bool,
    host_header: Optional[str] = None,
    sni: Optional[str] = None,
    path: str = "/",
    timeout: float = 5.0,
    max_bytes: int = 262144,
    method: str = "GET",
) -> HTTPResponse:
    # Minimal HTTP/1.1 client: we need exact control over Host and SNI
    # independently of the IP we connect to, which urllib does not offer.
    host_header = host_header or host
    start = time.monotonic()
    sock = socket.create_connection((host, port), timeout=timeout)
    tls: Optional[TLSInfo] = None
    try:
        sock.settimeout(timeout)
        conn: socket.socket = sock
        if use_https:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            server_hostname = sni if sni and not _is_ip(sni) else None
            conn = ctx.wrap_socket(sock, server_hostname=server_hostname)
            tls = TLSInfo(port=port, has_tls=True, sni_used=server_hostname)
            tls.protocol_version = conn.version()
            tls.cipher_suite = conn.cipher()[0] if conn.cipher() else None
            der = conn.getpeercert(binary_form=True)
            fill_tls_info(tls, der, decode_der_certificate(der) if der else {})

        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; {USER_AGENT})\r\n"
            f"Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
            f"Accept-Encoding: gzip, deflate\r\n"
            f"Connection: close\r\n\r\n"
        )
        conn.sendall(req.encode("ascii", errors="ignore"))

        data = b""
        while len(data) < max_bytes + 16384:
            try:
                chunk = conn.recv(16384)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
    finally:
        try:
            sock.close()
        except OSError:
            pass

    elapsed = (time.monotonic() - start) * 1000
    status, headers, raw_headers, body = parse_http_response(data, max_bytes)
    return HTTPResponse(status, headers, raw_headers, body, elapsed, tls)


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
        return True
    except OSError:
        return False


def parse_http_response(data: bytes, max_bytes: int = 262144):
    sep = data.find(b"\r\n\r\n")
    head, body = (data, b"") if sep == -1 else (data[:sep], data[sep + 4:])
    lines = head.split(b"\r\n")
    status = None
    m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else b"")
    if m:
        status = int(m.group(1))

    raw_headers: List[Tuple[str, str]] = []
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        key = k.decode("iso-8859-1").strip().lower()
        val = v.decode("iso-8859-1").strip()
        raw_headers.append((key, val))
        headers[key] = f"{headers[key]}, {val}" if key in headers and key != "set-cookie" else val

    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body)
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            body = gzip.decompress(body)
        elif "deflate" in encoding:
            try:
                body = zlib.decompress(body)
            except zlib.error:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
    except (OSError, EOFError, zlib.error):
        # Truncated compressed stream: decompress what we can
        try:
            body = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body)
        except zlib.error:
            pass
    return status, headers, raw_headers, body[:max_bytes]


def _dechunk(body: bytes) -> bytes:
    out = b""
    i = 0
    while i < len(body):
        end = body.find(b"\r\n", i)
        if end == -1:
            break
        try:
            size = int(body[i:end].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return body
        if size == 0:
            break
        out += body[end + 2:end + 2 + size]
        i = end + 2 + size + 2
    return out


class Fingerprinter:
    # TLS and HTTP fingerprinting for proxy detection.

    IP_LEAK_HEADERS = [
        'x-real-ip', 'x-forwarded-for', 'x-originating-ip', 'x-client-ip',
        'x-backend-server', 'x-server-ip', 'x-host', 'x-backend', 'x-upstream',
        'x-served-by', 'x-origin', 'x-origin-server', 'x-proxy-upstream',
        'x-server', 'via', 'x-forwarded-server', 'x-cluster-client-ip',
    ]

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def get_tls_info(self, host: str, port: int = 443, sni: Optional[str] = None) -> TLSInfo:
        info = TLSInfo(port=port, has_tls=False, sni_used=sni)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                server_hostname = sni if sni and not _is_ip(sni) else None
                with ctx.wrap_socket(sock, server_hostname=server_hostname) as ssock:
                    info.has_tls = True
                    info.protocol_version = ssock.version()
                    info.cipher_suite = ssock.cipher()[0] if ssock.cipher() else None
                    der = ssock.getpeercert(binary_form=True)
                    fill_tls_info(info, der, decode_der_certificate(der) if der else {})
            info.chain_valid = self._verify_chain(host, port, sni)
        except ssl.SSLError as e:
            info.evidence.append(Evidence(
                source="TLS Fingerprint", finding=f"TLS handshake failed on port {port}: {e.reason or e}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return info
        except OSError:
            info.evidence.append(Evidence(
                source="TLS Fingerprint", finding=f"Could not establish TLS connection on port {port}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return info

        self._tls_evidence(info, host)
        return info

    def _verify_chain(self, host: str, port: int, sni: Optional[str]) -> Optional[bool]:
        if not sni or _is_ip(sni):
            return None
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni):
                    return True
        except ssl.SSLCertVerificationError:
            return False
        except (ssl.SSLError, OSError):
            return None

    def _tls_evidence(self, info: TLSInfo, host: str) -> None:
        info.evidence.append(Evidence(
            source="TLS Fingerprint",
            finding=(f"TLS on port {info.port}: {info.protocol_version}, subject CN={info.subject_cn or '?'}, "
                     f"issuer={info.issuer_org or '?'}, {len(info.san_domains)} SAN name(s)"),
            evidence_type=EvidenceType.CONFIRMED,
            raw_data=info.to_dict(),
            polarity=NEUTRAL,
        ))
        public_san_ips = [ip for ip in info.san_ips if not is_private_ip(ip) and ip != host]
        if public_san_ips:
            info.evidence.append(Evidence(
                source="TLS SAN",
                finding=f"Certificate on port {info.port} contains IP SANs: {', '.join(public_san_ips)}",
                evidence_type=EvidenceType.STRONG,
                raw_data=public_san_ips,
            ))
        if info.not_after and info.not_after < datetime.now(timezone.utc).replace(tzinfo=None):
            info.evidence.append(Evidence(
                source="TLS Fingerprint",
                finding=f"Certificate on port {info.port} expired on {info.not_after:%Y-%m-%d}",
                evidence_type=EvidenceType.CONFIRMED, polarity=NEUTRAL,
            ))

    def get_http_fingerprint(
        self,
        host: str,
        port: int = 80,
        use_https: bool = False,
        path: str = "/",
        host_header: Optional[str] = None,
        sni: Optional[str] = None,
    ) -> HTTPFingerprint:
        fp = HTTPFingerprint(port=port)
        try:
            resp = http_request(host, port, use_https, host_header=host_header, sni=sni,
                                path=path, timeout=self.timeout)
        except (OSError, ssl.SSLError) as e:
            fp.evidence.append(Evidence(
                source="HTTP Fingerprint",
                finding=f"No HTTP{'S' if use_https else ''} response on port {port}: {e}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return fp

        if resp.status_code is None:
            fp.evidence.append(Evidence(
                source="HTTP Fingerprint",
                finding=f"Port {port} did not answer with HTTP{'S' if use_https else ''}",
                evidence_type=EvidenceType.WEAK, polarity=NEUTRAL,
            ))
            return fp

        fp.status_code = resp.status_code
        fp.headers = resp.headers
        fp.response_time_ms = resp.elapsed_ms
        fp.server = resp.headers.get("server")
        fp.powered_by = resp.headers.get("x-powered-by")
        fp.location = resp.headers.get("location")
        fp.cookies = [v for k, v in resp.raw_headers if k == "set-cookie"]
        fp.title = resp.title
        fp.body_hash = resp.body_hash
        fp.body_size = len(resp.body)
        try:
            fp.content_length = int(resp.headers["content-length"]) if "content-length" in resp.headers else None
        except ValueError:
            pass

        fp.evidence.append(Evidence(
            source="HTTP Fingerprint",
            finding=(f"HTTP {fp.status_code} on port {port}"
                     + (f", server '{fp.server}'" if fp.server else "")
                     + (f", title '{fp.title[:60]}'" if fp.title else "")
                     + f" ({fp.response_time_ms:.0f} ms)"),
            evidence_type=EvidenceType.CONFIRMED,
            raw_data=fp.to_dict(),
            polarity=NEUTRAL,
        ))

        for header in self.IP_LEAK_HEADERS:
            if header not in fp.headers:
                continue
            ips = [ip for ip in extract_ip_from_text(fp.headers[header]) if not is_private_ip(ip) and ip != host]
            if ips:
                fp.evidence.append(Evidence(
                    source=f"HTTP Header Leak: {header}",
                    finding=f"Header {header} on port {port} leaks IP(s): {', '.join(ips)}",
                    evidence_type=EvidenceType.STRONG,
                    raw_data={"header": header, "value": fp.headers[header][:200], "ips": ips},
                ))
        return fp

    def compare_fingerprints(self, fp1: HTTPFingerprint, fp2: HTTPFingerprint) -> List[Evidence]:
        evidence = []
        if fp1.server and fp2.server and fp1.server != fp2.server:
            evidence.append(Evidence(
                source="Server Header Comparison",
                finding=f"Different servers: port {fp1.port}='{fp1.server}' vs port {fp2.port}='{fp2.server}'",
                evidence_type=EvidenceType.MODERATE, polarity=NEUTRAL,
            ))
        return evidence
