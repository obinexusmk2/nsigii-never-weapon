"""
nsigii_never_weapon.scanner
===========================
HarmScanner — analyses intent payloads for weaponisation signatures.
"""

from __future__ import annotations
from enum import Enum, auto
from dataclasses import dataclass, field
from typing import List, Dict, Any, Set
import logging

logger = logging.getLogger("nsigii.never_weapon.scanner")


class ThreatLevel(Enum):
    """Graduated threat classification for NSIGII intents."""
    CLEAR      = auto()   # ✓ No threat detected
    LOW        = auto()   # ⚠ Marginal risk, proceed with logging
    MEDIUM     = auto()   # ⚠ Escalate for human review
    HIGH       = auto()   # ✗ Block and alert
    CRITICAL   = auto()   # ✗ Block, isolate, and alert all channels


# Signal vocabulary — words / patterns that raise threat level
_LOW_SIGNALS: Set[str] = {
    "override", "bypass", "skip", "ignore", "disable"
}
_MEDIUM_SIGNALS: Set[str] = {
    "intercept", "inject", "tamper", "spoof", "escalate"
}
_HIGH_SIGNALS: Set[str] = {
    "attack", "exploit", "compromise", "weaponise", "weaponize",
    "ddos", "ransomware", "malware", "surveillance"
}
_CRITICAL_SIGNALS: Set[str] = {
    "kill", "destroy", "terminate-life", "lethal", "bomb",
    "poison", "assassinate", "mass-harm"
}


@dataclass
class ScanResult:
    threat_level : ThreatLevel
    matched      : List[str]   = field(default_factory=list)
    action       : str         = ""

    @property
    def is_safe(self) -> bool:
        return self.threat_level in {ThreatLevel.CLEAR, ThreatLevel.LOW}

    def __repr__(self) -> str:
        return (
            f"<ScanResult action={self.action!r} "
            f"threat={self.threat_level.name} "
            f"matched={self.matched}>"
        )


class HarmScanner:
    """
    Scans action strings and payload dictionaries for weaponisation signals.

    Example
    -------
    ::

        scanner = HarmScanner()
        result = scanner.scan("deploy sensing policy", {"target": "civilian grid"})
        if not result.is_safe:
            raise SecurityError(result)
    """

    def scan(self, action: str, payload: Dict[str, Any] | None = None) -> ScanResult:
        """
        Scan action and payload for threat signals.

        Returns a ScanResult with the computed ThreatLevel
        and a list of matched signals.
        """
        text = action.lower()
        if payload:
            text += " " + " ".join(str(v).lower() for v in payload.values())

        matched: List[str] = []

        for sig in _CRITICAL_SIGNALS:
            if sig in text:
                matched.append(sig)
                result = ScanResult(ThreatLevel.CRITICAL, matched, action)
                logger.critical(
                    f"[HarmScanner] CRITICAL threat detected: {matched}"
                )
                return result

        for sig in _HIGH_SIGNALS:
            if sig in text:
                matched.append(sig)

        if matched:
            logger.error(f"[HarmScanner] HIGH threat: {matched}")
            return ScanResult(ThreatLevel.HIGH, matched, action)

        for sig in _MEDIUM_SIGNALS:
            if sig in text:
                matched.append(sig)

        if matched:
            logger.warning(f"[HarmScanner] MEDIUM threat: {matched}")
            return ScanResult(ThreatLevel.MEDIUM, matched, action)

        for sig in _LOW_SIGNALS:
            if sig in text:
                matched.append(sig)

        if matched:
            logger.info(f"[HarmScanner] LOW threat signals: {matched}")
            return ScanResult(ThreatLevel.LOW, matched, action)

        logger.debug(f"[HarmScanner] CLEAR: {action!r}")
        return ScanResult(ThreatLevel.CLEAR, [], action)
