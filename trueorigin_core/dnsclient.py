# Minimal DNS client (RFC 1035) built on the standard library.
# The system resolver (getaddrinfo) only answers A/AAAA queries; origin
# discovery also needs MX, TXT (SPF), NS and CNAME records.

import os
import random
import socket
import struct
import threading
from typing import Dict, List, Optional, Tuple

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28

TYPE_NAMES = {
    TYPE_A: "A", TYPE_NS: "NS", TYPE_CNAME: "CNAME", TYPE_SOA: "SOA",
    TYPE_MX: "MX", TYPE_TXT: "TXT", TYPE_AAAA: "AAAA",
}

RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3

FALLBACK_RESOLVERS = ["1.1.1.1", "8.8.8.8"]


class DNSError(Exception):
    pass


def system_nameservers() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1].split("%", 1)[0])
    except OSError:
        pass
    return servers


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii")
        if len(raw) > 63:
            raise DNSError(f"Label too long: {label}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int, txid: Optional[int] = None) -> Tuple[int, bytes]:
    txid = random.randint(0, 0xFFFF) if txid is None else txid
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD=1
    return txid, header + encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    labels: List[str] = []
    jumped_end: Optional[int] = None
    while True:
        if offset >= len(msg) or depth > 20:
            raise DNSError("Malformed name")
        length = msg[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise DNSError("Malformed pointer")
            ptr = ((length & 0x3F) << 8) | msg[offset + 1]
            if jumped_end is None:
                jumped_end = offset + 2
            offset = ptr
            depth += 1
            continue
        offset += 1
        if length == 0:
            break
        labels.append(msg[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (jumped_end if jumped_end is not None else offset)


def parse_response(msg: bytes) -> Dict[str, object]:
    if len(msg) < 12:
        raise DNSError("Truncated header")
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(msg, offset)
        offset += 4

    answers: List[Dict[str, object]] = []
    for _ in range(an):
        name, offset = _read_name(msg, offset)
        if offset + 10 > len(msg):
            raise DNSError("Truncated record")
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
        offset += 10
        rdata_start = offset
        rdata = msg[offset:offset + rdlen]
        offset += rdlen

        value: object
        if rtype == TYPE_A and rdlen == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == TYPE_AAAA and rdlen == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (TYPE_NS, TYPE_CNAME):
            value, _ = _read_name(msg, rdata_start)
        elif rtype == TYPE_MX:
            pref = struct.unpack(">H", rdata[:2])[0]
            exch, _ = _read_name(msg, rdata_start + 2)
            value = (pref, exch)
        elif rtype == TYPE_TXT:
            parts = []
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", errors="replace"))
                i += 1 + ln
            value = "".join(parts)
        elif rtype == TYPE_SOA:
            mname, o = _read_name(msg, rdata_start)
            rname, _ = _read_name(msg, o)
            value = (mname, rname)
        else:
            value = rdata.hex()

        answers.append({"name": name, "type": rtype, "ttl": ttl, "value": value})

    return {
        "id": txid,
        "rcode": flags & 0x000F,
        "truncated": bool(flags & 0x0200),
        "answers": answers,
    }


class DNSClient:
    # Tiny stub resolver with UDP + TCP fallback and a small shared cache.

    _cache: Dict[Tuple[str, int, str], Dict[str, object]] = {}
    _lock = threading.Lock()

    def __init__(self, nameservers: Optional[List[str]] = None, timeout: float = 3.0, retries: int = 1):
        env = os.environ.get("TRUEORIGIN_RESOLVER")
        if nameservers:
            self.nameservers = nameservers
        elif env:
            self.nameservers = [s.strip() for s in env.split(",") if s.strip()]
        else:
            self.nameservers = system_nameservers() or list(FALLBACK_RESOLVERS)
        self.timeout = timeout
        self.retries = retries

    def query(self, name: str, qtype: int) -> Dict[str, object]:
        key = (name.lower().rstrip("."), qtype, ",".join(self.nameservers))
        with self._lock:
            if key in self._cache:
                return self._cache[key]

        last_error: Optional[Exception] = None
        for server in self.nameservers:
            for _ in range(self.retries + 1):
                try:
                    resp = self._query_udp(server, name, qtype)
                    if resp["truncated"]:
                        resp = self._query_tcp(server, name, qtype)
                    with self._lock:
                        self._cache[key] = resp
                    return resp
                except (OSError, DNSError) as exc:
                    last_error = exc
        raise DNSError(f"DNS query failed for {name} ({TYPE_NAMES.get(qtype, qtype)}): {last_error}")

    def _family(self, server: str) -> int:
        return socket.AF_INET6 if ":" in server else socket.AF_INET

    def _query_udp(self, server: str, name: str, qtype: int) -> Dict[str, object]:
        txid, packet = build_query(name, qtype)
        with socket.socket(self._family(server), socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (server, 53))
            while True:
                data, _ = sock.recvfrom(4096)
                resp = parse_response(data)
                if resp["id"] == txid:
                    return resp

    def _query_tcp(self, server: str, name: str, qtype: int) -> Dict[str, object]:
        txid, packet = build_query(name, qtype)
        with socket.create_connection((server, 53), timeout=self.timeout) as sock:
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            hdr = self._recv_exact(sock, 2)
            length = struct.unpack(">H", hdr)[0]
            resp = parse_response(self._recv_exact(sock, length))
            if resp["id"] != txid:
                raise DNSError("Transaction id mismatch")
            return resp

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise DNSError("Connection closed")
            buf += chunk
        return buf

    def _values(self, name: str, qtype: int) -> List[object]:
        resp = self.query(name, qtype)
        return [a["value"] for a in resp["answers"] if a["type"] == qtype]  # type: ignore[index]

    def query_a(self, name: str) -> List[str]:
        return [str(v) for v in self._values(name, TYPE_A)]

    def query_aaaa(self, name: str) -> List[str]:
        return [str(v) for v in self._values(name, TYPE_AAAA)]

    def query_txt(self, name: str) -> List[str]:
        return [str(v) for v in self._values(name, TYPE_TXT)]

    def query_ns(self, name: str) -> List[str]:
        return [str(v).rstrip(".").lower() for v in self._values(name, TYPE_NS)]

    def query_mx(self, name: str) -> List[Tuple[int, str]]:
        return sorted((int(p), str(h).rstrip(".").lower()) for p, h in self._values(name, TYPE_MX))  # type: ignore[misc]

    def cname_chain(self, name: str) -> List[str]:
        # The resolver returns the full CNAME chain alongside A answers
        resp = self.query(name, TYPE_A)
        return [str(a["value"]).rstrip(".").lower() for a in resp["answers"] if a["type"] == TYPE_CNAME]  # type: ignore[index]
