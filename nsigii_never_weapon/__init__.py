"""
nsigii-never-weapon
===================
NSIGII Pillar 2: Never a Weapon

This SDK enforces the principle that no NSIGII component may
be weaponised, repurposed for harm, or deployed in adversarial contexts.

Responsibilities
----------------
- HarmScanner    : scans intent payloads for weaponisation signals
- SafetyBroker   : brokers all outbound actions through a safety gate
- ThreatLevel    : classifies the threat level of any given intent
- SafetyPolicy   : composable rule engine for Pillar 2
"""

from nsigii_never_weapon.scanner import HarmScanner, ThreatLevel
from nsigii_never_weapon.broker import SafetyBroker
from nsigii_never_weapon.policy import SafetyPolicy

__version__ = "0.1.0"
__all__ = ["HarmScanner", "ThreatLevel", "SafetyBroker", "SafetyPolicy"]
