from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import json

from .logging_setup import log
from .ui_primitives import err, ok

# ═══════════════════════════════════════════════════════════════
# CONFIG MODEL
# ═══════════════════════════════════════════════════════════════


CONFIG_PATH = Path.home() / ".config" / "oinbox" / "config.json"

class OHeaderConfig:
    """Runtime configuration — persisted to ~/.config/oinbox/config.json."""

    DEFAULTS: Dict[str, Any] = {
        "output_dir":       "oheader_results",
        "save_json":        True,
        "geoip_enabled":    False,
        "w_spf_fail":       25,
        "w_dkim_fail":      25,
        "w_dmarc_fail":     20,
        "w_spf_soft":       10,
        "w_no_auth":        15,
        "w_reply_mismatch": 15,
        "w_x_mailer":        5,
        "w_return_path":    10,
        "w_high_hops":       5,
        "w_large_delay":     5,
    }

    def __init__(self) -> None:
        for k, v in self.DEFAULTS.items():
            setattr(self, k, v)
        self._load()

    # ── persistence ──────────────────────────────────────────
    def _load(self) -> None:
        if CONFIG_PATH.is_file():
            try:
                data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                for k, v in data.items():
                    if k in self.DEFAULTS and type(v) is type(self.DEFAULTS[k]):
                        setattr(self, k, v)
            except Exception as exc:
                log.warning("Could not load config: %s", exc)

    def save(self) -> None:
        try:
            CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            data = {k: getattr(self, k) for k in self.DEFAULTS}
            CONFIG_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
            ok(f"Config saved → {CONFIG_PATH}")
        except Exception as exc:
            err(f"Could not save config: {exc}")

    def as_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.DEFAULTS}
