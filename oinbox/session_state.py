from __future__ import annotations

from typing import Dict, Optional

from .config_model import OHeaderConfig

# ═══════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════
# _CFG is a long-lived config instance (attribute-mutated in place).
# _LAST_RESULT is reassigned at runtime, so other modules access it
# qualified (session_state._LAST_RESULT) to see the live value.

_CFG          = OHeaderConfig()
_LAST_RESULT: Optional[Dict] = None
