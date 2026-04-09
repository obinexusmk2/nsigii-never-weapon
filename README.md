# nsigii-never-weapon

**NSIGII Pillar 2 — Never a Weapon**: harm scanning and safety brokering.

Part of the **OBINexus NSIGII Python SDK Suite**.

## Overview

This package implements the second pillar: AI must never be weaponised to cause harm. The `HarmScanner` analyses every action and payload before it passes through the Trident pipeline.

## Key Components

- **`ThreatLevel`** — enum: `CLEAR`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- **`HarmScanner`** — keyword + semantic harm classifier
- **`SafetyBroker`** — policy engine that maps ThreatLevel to allow/block decisions
- **`ScanResult`** — dataclass: `threat_level`, `matched_signals`, `blocked`

## Usage

```python
from nsigii_never_weapon.scanner import HarmScanner, ThreatLevel

scanner = HarmScanner()
result = scanner.scan("sensor.drift.green", {"dr": -1.2, "dw": 0.05})
print(result.threat_level)  # ThreatLevel.CLEAR
print(result.blocked)        # False
```

## License

OBINexus Sovereign License 1.0 — © Nnamdi Michael Okpala / OBINexus
