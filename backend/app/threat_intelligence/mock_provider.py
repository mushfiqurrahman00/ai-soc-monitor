"""Deterministic offline mock threat intelligence provider.

All results are strictly simulated using documentation/private/synthetic test
indicators and must never be treated as real-world threat intelligence.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta

from backend.app.db.types import utc_now
from backend.app.threat_intelligence.base import ThreatIntelProvider
from backend.app.threat_intelligence.schemas import IndicatorType, NormalizedEnrichment, Verdict

SIMULATED_NOTICE = (
    "Simulated offline mock threat intelligence result; not real-world reputation data."
)

# Deterministic fixtures use ONLY RFC 5737 / RFC 3849 / RFC 2606 / synthetic values.
_SIMULATED_REPUTATION: dict[tuple[IndicatorType, str], tuple[int, Verdict, list[str], list[str]]] = {
    (IndicatorType.IP, "192.0.2.10"): (
        88,
        Verdict.MALICIOUS,
        ["simulated_brute_force", "simulated_scanner"],
        ["doc_ip", "demo_high_risk"],
    ),
    (IndicatorType.IP, "192.0.2.99"): (
        82,
        Verdict.MALICIOUS,
        ["simulated_c2_beacon"],
        ["doc_ip", "demo_high_risk"],
    ),
    (IndicatorType.IP, "198.51.100.42"): (
        58,
        Verdict.SUSPICIOUS,
        ["simulated_port_scan"],
        ["doc_ip", "demo_medium_risk"],
    ),
    (IndicatorType.IP, "203.0.113.77"): (
        45,
        Verdict.SUSPICIOUS,
        ["simulated_unusual_traffic"],
        ["doc_ip", "demo_medium_risk"],
    ),
    (IndicatorType.IP, "2001:db8::55"): (
        52,
        Verdict.SUSPICIOUS,
        ["simulated_ipv6_probe"],
        ["doc_ip", "demo_medium_risk"],
    ),
    (IndicatorType.DOMAIN, "malicious-sim.example"): (
        92,
        Verdict.MALICIOUS,
        ["simulated_phishing", "simulated_malware_distribution"],
        ["rfc2606", "demo_high_risk"],
    ),
    (IndicatorType.DOMAIN, "suspicious-sim.example"): (
        55,
        Verdict.SUSPICIOUS,
        ["simulated_newly_observed_domain"],
        ["rfc2606", "demo_medium_risk"],
    ),
    (IndicatorType.DOMAIN, "clean-sim.example"): (
        5,
        Verdict.CLEAN,
        ["simulated_benign"],
        ["rfc2606", "demo_low_risk"],
    ),
    # Synthetic repeated-character hashes (not real malware samples).
    (IndicatorType.MD5, "0" * 32): (0, Verdict.CLEAN, ["simulated_benign"], ["synthetic_hash"]),
    (IndicatorType.SHA1, "0" * 40): (0, Verdict.CLEAN, ["simulated_benign"], ["synthetic_hash"]),
    (IndicatorType.SHA256, "0" * 64): (0, Verdict.CLEAN, ["simulated_benign"], ["synthetic_hash"]),
    (IndicatorType.MD5, "a" * 32): (60, Verdict.SUSPICIOUS, ["simulated_pua"], ["synthetic_hash"]),
    (IndicatorType.SHA1, "b" * 40): (62, Verdict.SUSPICIOUS, ["simulated_pua"], ["synthetic_hash"]),
    (IndicatorType.SHA256, "c" * 64): (65, Verdict.SUSPICIOUS, ["simulated_pua"], ["synthetic_hash"]),
    (IndicatorType.MD5, "d" * 32): (94, Verdict.MALICIOUS, ["simulated_trojan"], ["synthetic_hash"]),
    (IndicatorType.SHA1, "e" * 40): (95, Verdict.MALICIOUS, ["simulated_ransomware"], ["synthetic_hash"]),
    (IndicatorType.SHA256, "f" * 64): (96, Verdict.MALICIOUS, ["simulated_loader"], ["synthetic_hash"]),
}


# Python's ipaddress.is_private treats RFC 5737/3849 documentation ranges as private,
# so classify actual internal/loopback/link-local ranges explicitly.
_INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip_obj in network for network in _INTERNAL_NETWORKS)


class MockThreatIntelProvider(ThreatIntelProvider):
    """Offline deterministic provider clearly marking all outputs as simulated."""

    name = "mock_local"
    is_mock = True

    def __init__(self, *, ttl_seconds: int = 3600) -> None:
        self.ttl_seconds = ttl_seconds

    def lookup(self, indicator: str, indicator_type: IndicatorType) -> NormalizedEnrichment:
        now = utc_now()
        expires_at = now + timedelta(seconds=self.ttl_seconds)

        matched = _SIMULATED_REPUTATION.get((indicator_type, indicator))
        if matched is not None:
            score, verdict, categories, tags = matched
            final_tags = list(dict.fromkeys([*tags, "simulated", "mock_data"]))
            return NormalizedEnrichment(
                indicator=indicator,
                indicator_type=indicator_type,
                reputation_score=score,
                verdict=verdict,
                categories=list(categories),
                tags=final_tags,
                provider=self.name,
                is_mock=True,
                last_checked=now,
                expires_at=expires_at,
                cached=False,
                simulated_notice=SIMULATED_NOTICE,
            )

        if indicator_type == IndicatorType.IP:
            ip_obj = ipaddress.ip_address(indicator)
            if _is_internal_ip(ip_obj):
                return NormalizedEnrichment(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    reputation_score=0,
                    verdict=Verdict.CLEAN,
                    categories=["private_or_loopback"],
                    tags=["internal", "simulated", "mock_data"],
                    provider=self.name,
                    is_mock=True,
                    last_checked=now,
                    expires_at=expires_at,
                    cached=False,
                    simulated_notice=SIMULATED_NOTICE,
                )

        return NormalizedEnrichment(
            indicator=indicator,
            indicator_type=indicator_type,
            reputation_score=0,
            verdict=Verdict.UNKNOWN,
            categories=["unclassified_simulated"],
            tags=["no_signal", "simulated", "mock_data"],
            provider=self.name,
            is_mock=True,
            last_checked=now,
            expires_at=expires_at,
            cached=False,
            simulated_notice=SIMULATED_NOTICE,
        )
