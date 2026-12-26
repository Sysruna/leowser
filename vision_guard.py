# SPDX-License-Identifier: Apache-2.0
"""Conditional Active Vision budget, 3-strike identical screen hash HITL guard, and terminal clear helper."""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Optional

DEFAULT_MAX_HASH_REPEATS = 3
DEFAULT_MAX_VISION_CROPS = 3
DEFAULT_OCR_CONFIDENCE_FLOOR = 0.75


def hash_screen(payload: bytes | str) -> str:
    """Compute canonical SHA-256 digest for screenshot bytes or normalized DOM text."""
    if isinstance(payload, str):
        norm = re.sub(r"\s+", " ", payload).strip().encode("utf-8")
    else:
        norm = bytes(payload or b"")
    return "sha256:" + hashlib.sha256(norm).hexdigest()


class ScreenHashGuard:
    """Detect stuck UI loops: 3 consecutive identical screen hashes escalate to WAITING_HITL."""

    def __init__(self, max_repeats: int = DEFAULT_MAX_HASH_REPEATS) -> None:
        self.max_repeats = max(2, int(max_repeats))
        self.last_hash: Optional[str] = None
        self.repeat_count: int = 0

    def observe(self, payload: bytes | str) -> Dict[str, Any]:
        digest = hash_screen(payload)
        if digest == self.last_hash:
            self.repeat_count += 1
        else:
            self.last_hash = digest
            self.repeat_count = 1
        escalate = self.repeat_count >= self.max_repeats
        return {
            "hash": digest,
            "repeatCount": self.repeat_count,
            "maxRepeats": self.max_repeats,
            "shouldEscalateHitl": escalate,
            "state": "WAITING_HITL" if escalate else "EXECUTING",
        }

    def reset(self) -> None:
        self.last_hash = None
        self.repeat_count = 0


class ActiveVisionBudget:
    """Conditional Active Vision: only allow crop/sharpen when DOM text fails or OCR confidence is low."""

    def __init__(
        self,
        max_crops: int = DEFAULT_MAX_VISION_CROPS,
        ocr_confidence_floor: float = DEFAULT_OCR_CONFIDENCE_FLOOR,
    ) -> None:
        self.max_crops = max(1, int(max_crops))
        self.ocr_confidence_floor = float(ocr_confidence_floor)
        self.used_crops: int = 0

    def should_invoke_crop(
        self,
        *,
        dom_text_failed: bool = False,
        ocr_confidence: Optional[float] = None,
    ) -> Dict[str, Any]:
        if self.used_crops >= self.max_crops:
            return {"allow": False, "reason": "vision_budget_exhausted", "usedCrops": self.used_crops, "maxCrops": self.max_crops}
        low_ocr = ocr_confidence is not None and float(ocr_confidence) < self.ocr_confidence_floor
        if not dom_text_failed and not low_ocr:
            return {"allow": False, "reason": "dom_text_sufficient", "usedCrops": self.used_crops, "maxCrops": self.max_crops}
        self.used_crops += 1
        return {
            "allow": True,
            "reason": "dom_text_failed" if dom_text_failed else "low_ocr_confidence",
            "usedCrops": self.used_crops,
            "maxCrops": self.max_crops,
        }


def prepare_terminal_capture_cmd(cmd: str) -> str:
    """Prepend `clear; ` before terminal canvas captures to avoid ghost pixels in OCR/vision frames."""
    raw = str(cmd or "").strip()
    if not raw:
        return "clear;"
    if re.match(r"^(?:clear\b|reset\b|printf\s+['\"]\\033\[2J)", raw):
        return raw
    return f"clear; {raw}"
