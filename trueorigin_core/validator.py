# Target validation module
# Checks format, resolves hostnames, and verifies reachability.

import socket
import concurrent.futures
import subprocess
import platform
from typing import Dict, Optional, Tuple, List
from dataclasses import dataclass

from .utils import (
    is_valid_domain, is_valid_ip, resolve_target, normalize_target,
    get_all_ips_for_domain, Evidence, EvidenceType, NEUTRAL
)


@dataclass
class ValidationResult:
    is_valid: bool
    is_reachable: bool
    target_ip: Optional[str]
    target_type: Optional[str]  # "ip" or "domain"
    original_target: str
    all_resolved_ips: List[str]
    error_message: Optional[str] = None
    evidence: List[Evidence] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = []


class TargetValidator:
    # Validates targets and checks reachability via ICMP/TCP.

    PROBE_PORTS = [80, 443, 22, 21, 25, 8080, 8443]

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def validate(self, target: str) -> ValidationResult:
        target = normalize_target(target)

        if not self._validate_format(target):
            return ValidationResult(
                is_valid=False,
                is_reachable=False,
                target_ip=None,
                target_type=None,
                original_target=target,
                all_resolved_ips=[],
                error_message="Invalid target format. Expected domain or IP address."
            )

        resolved_ip, target_type = resolve_target(target)
        if not resolved_ip:
            return ValidationResult(
                is_valid=True,
                is_reachable=False,
                target_ip=None,
                target_type=target_type,
                original_target=target,
                all_resolved_ips=[],
                error_message="Failed to resolve hostname to IP address."
            )

        all_ips = []
        if target_type == "domain":
            all_ips = get_all_ips_for_domain(target)
        else:
            all_ips = [resolved_ip]

        is_reachable, evidence = self._check_reachability(resolved_ip)

        if not is_reachable:
            return ValidationResult(
                is_valid=True,
                is_reachable=False,
                target_ip=resolved_ip,
                target_type=target_type,
                original_target=target,
                all_resolved_ips=all_ips,
                error_message="Target is not reachable via ICMP or common TCP ports.",
                evidence=evidence
            )

        return ValidationResult(
            is_valid=True,
            is_reachable=True,
            target_ip=resolved_ip,
            target_type=target_type,
            original_target=target,
            all_resolved_ips=all_ips,
            evidence=evidence
        )

    def _validate_format(self, target: str) -> bool:
        return is_valid_domain(target) or is_valid_ip(target)

    def _check_reachability(self, ip: str) -> Tuple[bool, List[Evidence]]:
        evidence = []

        icmp_reachable = self._icmp_ping(ip)
        if icmp_reachable:
            evidence.append(Evidence(
                source="ICMP Ping",
                finding=f"Host {ip} responds to ICMP echo requests",
                evidence_type=EvidenceType.CONFIRMED,
                polarity=NEUTRAL,
            ))
            return True, evidence

        evidence.append(Evidence(
            source="ICMP Ping",
            finding=f"Host {ip} does not respond to ICMP (may be filtered)",
            evidence_type=EvidenceType.WEAK,
            polarity=NEUTRAL,
        ))

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(self.PROBE_PORTS)) as pool:
            results = dict(zip(self.PROBE_PORTS, pool.map(lambda p: self._tcp_probe(ip, p), self.PROBE_PORTS)))
        open_ports = [p for p in self.PROBE_PORTS if results[p]]
        if open_ports:
            evidence.append(Evidence(
                source="TCP Probe",
                finding=f"Host {ip} responds on TCP port(s) {', '.join(map(str, open_ports))}",
                evidence_type=EvidenceType.CONFIRMED,
                polarity=NEUTRAL,
            ))
            return True, evidence

        return False, evidence

    def _icmp_ping(self, ip: str) -> bool:
        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), ip]
        elif system == "darwin":
            cmd = ["ping", "-c", "1", "-W", str(int(self.timeout * 1000)), ip]  # macOS: milliseconds
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(self.timeout)))), ip]
        if ":" in ip and system != "windows":
            cmd[0] = "ping6" if system == "darwin" else "ping"

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout + 2
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False

    def _tcp_probe(self, ip: str, port: int) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return True
        except OSError:
            return False

    def get_target_info(self, target: str) -> Dict:
        result = self.validate(target)
        return {
            "original_target": result.original_target,
            "target_type": result.target_type,
            "primary_ip": result.target_ip,
            "all_ips": result.all_resolved_ips,
            "is_valid": result.is_valid,
            "is_reachable": result.is_reachable,
            "error": result.error_message,
            "evidence": [e.to_dict() for e in result.evidence]
        }
