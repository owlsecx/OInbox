from __future__ import annotations

from typing import Any, Dict

from .config_model import OHeaderConfig

_CFG = OHeaderConfig()
LAST: Dict[str, Any] = {"result": None}         # what the menu analysed last
