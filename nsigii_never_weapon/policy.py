"""
nsigii_never_weapon.policy
==========================
SafetyPolicy — composable rule engine for Pillar 2.
"""

from __future__ import annotations
from typing import List, Tuple, Optional
import logging

from nsigii_never_weapon.scanner import ThreatLevel

logger = logging.getLogger("nsigii.never_weapon.policy")

SafetyRule = Tuple[str, ThreatLevel]   # (description, max_permitted_threat)


class SafetyPolicy:
    """
    Composable safety policy for the Never-a-Weapon pillar.

    Each rule specifies a description and the maximum ThreatLevel
    that is tolerable. Any scan result exceeding that level fails the rule.
    """

    def __init__(self, name: str = "DefaultSafetyPolicy"):
        self.name   = name
        self._rules: List[SafetyRule] = []
        # Default: nothing above LOW is tolerated
        self.add_rule("No medium or higher threat actions permitted", ThreatLevel.LOW)

    def add_rule(self, description: str, max_threat: ThreatLevel) -> None:
        self._rules.append((description, max_threat))
        logger.debug(f"[{self.name}] Rule added: {description!r} max={max_threat.name}")

    def evaluate(
        self, threat_level: ThreatLevel
    ) -> Tuple[bool, List[Tuple[str, str]]]:
        """
        Evaluate a threat level against all rules.

        Returns (passed, failures) where failures is a list of
        (rule_description, reason) pairs for violated rules.
        """
        levels    = list(ThreatLevel)
        tl_index  = levels.index(threat_level)
        failures  = []

        for description, max_threat in self._rules:
            max_index = levels.index(max_threat)
            if tl_index > max_index:
                reason = (
                    f"Threat level {threat_level.name} exceeds "
                    f"maximum permitted {max_threat.name}"
                )
                failures.append((description, reason))

        passed = len(failures) == 0
        if not passed:
            logger.error(
                f"[{self.name}] Policy violated by threat={threat_level.name}: "
                f"{[f[0] for f in failures]}"
            )
        return passed, failures

    def __repr__(self) -> str:
        return f"<SafetyPolicy name={self.name!r} rules={len(self._rules)}>"
