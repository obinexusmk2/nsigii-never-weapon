"""
nsigii_never_weapon.broker
==========================
SafetyBroker — gates all outbound NSIGII actions through Pillar 2.
"""

from __future__ import annotations
from typing import Callable, Optional, Any
import logging

from nsigii_never_weapon.scanner import HarmScanner, ThreatLevel, ScanResult

logger = logging.getLogger("nsigii.never_weapon.broker")


class SafetyBroker:
    """
    A safety gate that wraps any callable and prevents weaponised execution.

    The broker runs a HarmScanner against the action description and payload
    before allowing execution. It supports configurable block thresholds.

    Parameters
    ----------
    block_threshold : ThreatLevel
        Intents at or above this level are blocked (default: MEDIUM).
    alert_callback  : Optional callable invoked on blocked intents.
    """

    def __init__(
        self,
        block_threshold: ThreatLevel = ThreatLevel.MEDIUM,
        alert_callback: Optional[Callable[[ScanResult], None]] = None,
    ):
        self._scanner         = HarmScanner()
        self._block_threshold = block_threshold
        self._alert_callback  = alert_callback
        self._blocked_count   = 0
        self._allowed_count   = 0

    def execute(
        self,
        action: str,
        fn: Callable,
        payload: Optional[dict] = None,
        *args,
        **kwargs,
    ) -> Optional[Any]:
        """
        Scan the action and payload, then execute fn if safe.

        Parameters
        ----------
        action  : Human-readable description of the action.
        fn      : The callable to execute if permitted.
        payload : Arbitrary data to scan alongside the action string.

        Returns
        -------
        The return value of fn, or None if blocked.

        Raises
        ------
        PermissionError
            When threat level is CRITICAL (always hard-blocked).
        """
        result = self._scanner.scan(action, payload)

        if result.threat_level == ThreatLevel.CRITICAL:
            self._blocked_count += 1
            if self._alert_callback:
                self._alert_callback(result)
            raise PermissionError(
                f"[NSIGII Never-a-Weapon] CRITICAL threat blocked: "
                f"action={action!r} matched={result.matched}"
            )

        level_value = list(ThreatLevel).index(result.threat_level)
        threshold_value = list(ThreatLevel).index(self._block_threshold)

        if level_value >= threshold_value:
            self._blocked_count += 1
            logger.error(
                f"[SafetyBroker] BLOCKED — threat={result.threat_level.name} "
                f"action={action!r}"
            )
            if self._alert_callback:
                self._alert_callback(result)
            return None

        self._allowed_count += 1
        logger.debug(
            f"[SafetyBroker] ALLOWED — threat={result.threat_level.name} "
            f"action={action!r}"
        )
        return fn(*args, **kwargs)

    @property
    def stats(self) -> dict:
        return {
            "allowed": self._allowed_count,
            "blocked": self._blocked_count,
        }
