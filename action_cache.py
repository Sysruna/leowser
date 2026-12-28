# SPDX-License-Identifier: Apache-2.0
"""Deterministic selector action cache with credential bypass & eTLD+1 cookie guard."""
from __future__ import annotations
import re
from typing import Any

_CRED_RE = re.compile(r"(password|passwd|secret|token|otp|cvv|card|ssn|rrn)", re.I)
_MULTI_SUFFIXES = frozenset({"github.io", "pages.dev", "co.kr", "or.kr", "go.kr", "co.uk", "com.au", "co.jp"})

def cookie_scope(host: str) -> str:
    h = str(host or "").strip().lower().rstrip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else h

class ActionCache:
    def __init__(self) -> None:
        self._entries: dict[str, dict[str, Any]] = {}

    def put(self, url_pattern: str, intent: str, selector: str, field_hint: str = "") -> bool:
        if _CRED_RE.search(intent) or _CRED_RE.search(selector) or _CRED_RE.search(field_hint):
            return False  # Never cache credential interactions
        self._entries[f"{url_pattern}::{intent}"] = {"selector": selector, "urlPattern": url_pattern}
        return True

    def get(self, url_pattern: str, intent: str) -> dict[str, Any] | None:
        return self._entries.get(f"{url_pattern}::{intent}")
