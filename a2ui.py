"""A2UI v1.0 answer messages for the browser agent (self-contained, no CDN).

The agent's answer used to be one plain string (`result`). This module turns it
into A2UI v1.0 messages — the Google open protocol (Apache 2.0) for streaming a
UI from an agent to a renderer — so the mini-app can show a card, a key/value
summary, a list, badges and follow-up buttons instead of a wall of text.

What is produced
    [
      {"version": "1.0", "createSurface": {"surfaceId", "catalogId"}},
      {"version": "1.0", "updateComponents": {"surfaceId", "components": [...]}},
      {"version": "1.0", "updateDataModel": {"surfaceId", "path": "/", "value": {...}}},
    ]

Only the four agent-to-renderer messages of the spec are emitted here
(`createSurface`, `updateComponents`, `updateDataModel`, `deleteSurface`), and
only components of the Basic Catalog: Text, Column, Row, Card, List, Divider,
Button (plus Icon, passed through). `Badge` is not in the v1.0 catalog, so it is
emitted as a `Text` (variant caption) tagged through the vendor extension
metadata the spec allows (`@metadata.extensions.baKr`), which the mini-app
renderer styles as a pill.

Nothing here trusts the model. Every string is length-clamped and stripped of
control characters, every id is re-generated when it is not a safe token, every
child reference must resolve, `openUrl`/`copyText`/`runGoal` actions accept only
sane values, and a URL is kept only when it is http(s) with a host. The renderer
still builds DOM with textContent only; escaping here would be the second line
of defence, not the first.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

PROTOCOL_VERSION = "1.0"
CATALOG_ID = "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json"
SURFACE_DEFAULT = "answer"

MAX_MESSAGES = 12
MAX_COMPONENTS = 120
MAX_TEXT = 2000
MAX_TOTAL_TEXT = 20000
MAX_ITEMS = 24
MAX_DEPTH = 8

# A model answer is "thin" when it is a title and not the answer: below this
# much text, with no card/list/button to carry content, while the plain
# `summary` holds a real answer behind it.
THIN_TEXT_CHARS = 40
ANSWER_TEXT_CHARS = 80
STRUCTURE = {"Card", "List", "Button"}

COMPONENTS = {"Text", "Column", "Row", "Card", "List", "Divider", "Button", "Icon"}
VARIANTS = {"caption", "body"}
JUSTIFY = {"start", "center", "end", "spaceBetween", "spaceAround", "spaceEvenly", "stretch"}
ALIGN = {"start", "center", "end", "stretch"}
ACTIONS = {"openUrl", "runGoal", "copyText"}
BADGE = "badge"

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,40}$")
_PTR = re.compile(r"^(/[^/]{1,120}){0,8}$")


# ---------------------------------------------------------------- primitives
def clean_text(value: Any, limit: int = MAX_TEXT) -> str:
    """A literal string the renderer may print: no control chars, bounded."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "예" if value else "아니오"
    if isinstance(value, (int, float)):
        return str(value)
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return ""
    s = _CTRL.sub("", value).replace("\r\n", "\n").replace("\r", "\n").strip()
    return s[:limit]


def safe_url(value: Any) -> str:
    """Only an absolute http(s) URL with a host survives."""
    s = clean_text(value, 600)
    if not s:
        return ""
    # browsers ignore these inside a scheme, so they must not paper over one
    probe = s.replace("\t", "").replace("\n", "").replace("\r", "")
    probe = probe.replace("\\", "/")
    if not re.match(r"^https?://", probe, re.I):
        return ""
    try:
        parts = urlsplit(probe)
    except Exception:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    host = parts.hostname or ""
    if not host or " " in host:
        return ""
    if probe.startswith("//") or "//" in probe.split("://", 1)[0]:
        return ""
    return probe[:600]


def _id(raw: Any, fallback: str, used: set) -> str:
    s = clean_text(raw, 60)
    if not _TOKEN.match(s or ""):
        s = fallback
    base = s
    n = 2
    while s in used:
        s = "%s_%d" % (base, n)
        n += 1
    used.add(s)
    return s


def _ptr(raw: Any) -> str:
    s = clean_text(raw, 200)
    if not s:
        return ""
    if not s.startswith("/"):
        s = "/" + s
    if not _PTR.match(s) or ".." in s.split("/"):
        return ""
    return s


def _dyn_str(raw: Any) -> Any:
    """A DynamicString: literal string or {"@path": ...}.

    Function calls ({"@call": ...}) are dropped: the mini-app has no function
    catalog, and an unknown call would render as nothing anyway.
    """
    if isinstance(raw, dict):
        path = clean_text(raw.get("@path"), 200)
        if path:
            if path.startswith("/"):
                ptr = _ptr(path)
                return {"@path": ptr} if ptr else ""
            # a list template binds each item's own fields: keep it relative
            if re.match(r"^[A-Za-z0-9_~-]{1,60}(/[A-Za-z0-9_~-]{1,60}){0,4}$", path):
                return {"@path": path}
        return ""
    return clean_text(raw)


def _data_model(value: Any, depth: int = 0) -> Any:
    """A JSON-safe data model: dicts, lists, strings, numbers, booleans."""
    if depth > MAX_DEPTH:
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return clean_text(value, 4000)
    if isinstance(value, dict):
        out = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= 200:
                break
            key = clean_text(k, 60)
            if not key:
                continue
            out[key] = _data_model(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_data_model(v, depth + 1) for v in list(value)[:200]]
    return None


# ---------------------------------------------------------------- actions
def _action(raw: Any) -> dict | None:
    if not isinstance(raw, dict):
        return None
    event = raw.get("event") if isinstance(raw.get("event"), dict) else None
    call = raw.get("functionCall") if isinstance(raw.get("functionCall"), dict) else None
    name, ctx = "", {}
    if event:
        name = clean_text(event.get("name"), 40)
        src = event.get("context") if isinstance(event.get("context"), dict) else {}
    elif call:
        name = clean_text(call.get("call"), 40)
        src = call.get("args") if isinstance(call.get("args"), dict) else {}
    if name not in ACTIONS:
        return None
    for k, v in list(src.items())[:6]:
        key = clean_text(k, 40)
        if not key:
            continue
        if isinstance(v, dict) and v.get("@path"):
            path = _ptr(v.get("@path"))
            if path:
                ctx[key] = {"@path": path}
            continue
        if key == "url":
            u = safe_url(v)
            if u:
                ctx[key] = u
            continue
        ctx[key] = clean_text(v, 500)
    if name == "openUrl" and not ctx.get("url"):
        return None
    if name in ("runGoal", "copyText") and not (ctx.get("text") or ctx.get("goal")):
        return None
    out = {"event": {"name": name, "context": ctx}}
    if event:
        msg = clean_text(event.get("userMessage"), 120)
        if msg:
            out["event"]["userMessage"] = msg
    return out


# ---------------------------------------------------------------- components
def _component(raw: Any, uid: str, used: set, meta: dict) -> dict | None:
    """One component, sanitized. Unknown shapes are dropped."""
    if not isinstance(raw, dict):
        return None
    kind = clean_text(raw.get("component"), 30)
    if kind == "Badge":  # catalog has no Badge: same content, pill styling
        raw = dict(raw, component="Text", variant="caption")
        meta[uid] = dict(meta.get(uid) or {}, **{BADGE: True})
        kind = "Text"
    if kind not in COMPONENTS:
        return None
    out: dict[str, Any] = {"id": uid, "component": kind}

    if kind == "Text":
        out["text"] = _dyn_str(raw.get("text"))
        variant = clean_text(raw.get("variant"), 20)
        if variant in VARIANTS:
            out["variant"] = variant
        # v0.9-style hints (h1..h5) are kept as renderer style metadata so an
        # old prompt or cached answer still renders with hierarchy.
        hint = clean_text(raw.get("usageHint"), 20)
        if hint in ("h1", "h2", "h3", "h4", "h5", "title", "subtitle"):
            meta[uid] = dict(meta.get(uid) or {}, style=hint)
    elif kind in ("Column", "Row", "List"):
        children = raw.get("children")
        items: list = []
        if isinstance(children, list):
            for c in children[:MAX_ITEMS]:
                cid = clean_text(c, 60)
                if _TOKEN.match(cid or ""):
                    items.append(cid)
        elif isinstance(children, dict):
            tmpl = clean_text(children.get("componentId"), 60)
            path = _ptr(children.get("path"))
            if _TOKEN.match(tmpl or "") and path:
                out["children"] = {"componentId": tmpl, "path": path}
        if "children" not in out:
            out["children"] = items
        if kind == "List":
            direction = clean_text(raw.get("direction"), 20)
            out["direction"] = direction if direction in ("vertical", "horizontal") else "vertical"
        j = clean_text(raw.get("justify"), 20)
        if j in JUSTIFY:
            out["justify"] = j
        a = clean_text(raw.get("align"), 20)
        if a in ALIGN:
            out["align"] = a
    elif kind == "Card":
        out["child"] = clean_text(raw.get("child"), 60)
    elif kind == "Divider":
        axis = clean_text(raw.get("axis"), 20)
        out["axis"] = axis if axis in ("horizontal", "vertical") else "horizontal"
    elif kind == "Button":
        out["child"] = clean_text(raw.get("child"), 60)
        variant = clean_text(raw.get("variant"), 20)
        out["variant"] = variant if variant in ("default", "primary", "borderless") else "default"
        act = _action(raw.get("action"))
        if not act:
            return None
        out["action"] = act
    elif kind == "Icon":
        name = clean_text(raw.get("name"), 40)
        if not name:
            return None
        out["name"] = name
    return out


def _surface_id(raw: Any) -> str:
    s = clean_text(raw, 60)
    if re.match(r"^[A-Za-z0-9_.:-]{1,60}$", s or ""):
        return s
    return ""


def _fix_graph(components: list[dict]) -> list[dict]:
    """Keep the tree connected: drop dangling child refs, guarantee root."""
    ids = {c["id"]: c for c in components}
    for c in components:
        if c["component"] == "Card":
            if c.get("child") not in ids:
                c["component"] = "Column"
                c["children"] = []
                c.pop("child", None)
            continue
        if c["component"] in ("Column", "Row", "List"):
            ch = c.get("children")
            if isinstance(ch, list):
                c["children"] = [x for x in ch if x in ids]
            elif isinstance(ch, dict) and ch.get("componentId") not in ids:
                c["children"] = []
    kept = []
    for c in components:
        if c["component"] == "Button" and c.get("child") not in ids:
            continue  # a button without its label is not worth keeping
        if c["component"] == "Card" and not c.get("child"):
            continue
        kept.append(c)
    used = set()
    for c in kept:
        if c["component"] == "Card":
            used.add(c.get("child"))
        if c["component"] == "Button":
            used.add(c.get("child"))
        ch = c.get("children")
        if isinstance(ch, list):
            used.update(ch)
    # a component nobody references is unreachable; drop it
    reachable = ["root"] if any(c["id"] == "root" for c in kept) else []
    seen = set()
    stack = list(reachable)
    by_id = {c["id"]: c for c in kept}
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in by_id:
            continue
        seen.add(cur)
        c = by_id[cur]
        refs = []
        if c.get("child"):
            refs.append(c["child"])
        ch = c.get("children")
        if isinstance(ch, list):
            refs.extend(ch)
        elif isinstance(ch, dict) and ch.get("componentId"):
            refs.append(ch["componentId"])
        stack.extend(refs)
    out = [c for c in kept if c["id"] in seen]
    if not any(c["id"] == "root" for c in out) and out:
        top = [c["id"] for c in out if c["id"] not in used]
        out.insert(0, {"id": "root", "component": "Column", "children": top[:MAX_ITEMS]})
    return out


# ---------------------------------------------------------------- builders
class _Builder:
    """Collects components + data model with stable ids."""

    def __init__(self) -> None:
        self.parts: list[dict] = []
        self.data: dict[str, Any] = {}
        self.used: set[str] = set()
        self.meta: dict[str, dict] = {}
        self.n = 0

    def new_id(self, prefix: str) -> str:
        self.n += 1
        return _id(None, "%s%d" % (prefix, self.n), self.used)

    def text(self, value: Any, *, variant: str = "body", style: str = "", bind: bool = False,
             limit: int = MAX_TEXT) -> str | None:
        cid = self.new_id("t")
        if bind and value is not None:
            key = "v%d" % len(self.data)
            self.data[key] = clean_text(value, limit)
            body: Any = {"@path": "/" + key}
        else:
            body = clean_text(value, limit)
        if not body:
            return None
        comp = {"id": cid, "component": "Text", "text": body}
        if variant in VARIANTS:
            comp["variant"] = variant
        if style:
            self.meta[cid] = dict(self.meta.get(cid) or {}, style=style)
        self.parts.append(comp)
        return cid

    def badge(self, value: Any) -> str | None:
        cid = self.text(value, variant="caption", limit=60)
        if cid:
            self.meta[cid] = dict(self.meta.get(cid) or {}, **{BADGE: True})
        return cid

    def divider(self) -> str:
        cid = self.new_id("d")
        self.parts.append({"id": cid, "component": "Divider", "axis": "horizontal"})
        return cid

    def box(self, kind: str, children: list[str], **kw) -> str:
        cid = self.new_id("c" if kind == "Column" else "r")
        comp: dict[str, Any] = {"id": cid, "component": kind,
                                "children": [c for c in children if c]}
        comp.update(kw)
        self.parts.append(comp)
        return cid

    def kv(self, label: Any, value: Any) -> str | None:
        l = self.text(label, variant="caption", limit=120)
        v = self.text(value, bind=True, limit=400)
        if not v:
            return None
        kids = [x for x in (l, v) if x]
        return self.box("Row", kids, justify="spaceBetween", align="center")

    def button(self, label: Any, action: dict, variant: str = "primary") -> str | None:
        txt = self.text(label, variant="body", limit=60)
        if not txt:
            return None
        cid = self.new_id("b")
        self.parts.append({"id": cid, "component": "Button", "child": txt,
                           "variant": variant, "action": action})
        return cid

    def messages(self, surface: str, root_children: list[str], title: str = "") -> list[dict]:
        root = {"id": "root", "component": "Column", "children": [c for c in root_children if c]}
        comps = [root] + self.parts
        for c in comps:
            m = self.meta.get(c["id"])
            if m:
                c["@metadata"] = {"extensions": {"baKr": m}}
        comps = _fix_graph(comps)
        if not comps:
            return []
        return [
            {"version": PROTOCOL_VERSION,
             "createSurface": {"surfaceId": surface, "catalogId": CATALOG_ID}},
            {"version": PROTOCOL_VERSION,
             "updateComponents": {"surfaceId": surface, "components": comps[:MAX_COMPONENTS]}},
            {"version": PROTOCOL_VERSION,
             "updateDataModel": {"surfaceId": surface, "path": "/", "value": self.data}},
        ]


def _clamp_total(messages: list[dict]) -> list[dict]:
    """No single answer may carry an unbounded payload."""
    total = 0
    for m in messages:
        payload = m.get("updateComponents") or {}
        for c in payload.get("components") or []:
            if isinstance(c.get("text"), str):
                total += len(c["text"])
            if total > MAX_TOTAL_TEXT:
                c["text"] = c["text"][:200]
    return messages


def _components_of(messages: Any) -> list[dict]:
    """Every component in a message array, last definition of an id winning."""
    if not isinstance(messages, list):
        return []
    by_id: dict[str, dict] = {}
    order: list[str] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        payload = m.get("updateComponents")
        if not isinstance(payload, dict):
            continue
        cells = payload.get("components")
        if not isinstance(cells, list):
            continue
        for c in cells:
            if not isinstance(c, dict) or not isinstance(c.get("id"), str):
                continue
            if c["id"] not in by_id:
                order.append(c["id"])
            by_id[c["id"]] = c
    return [by_id[i] for i in order]


def _data_of(messages: Any) -> dict:
    """The data model a message array writes, merged for @path lookups."""
    data: dict[str, Any] = {}
    if not isinstance(messages, list):
        return data
    for m in messages:
        if not isinstance(m, dict):
            continue
        payload = m.get("updateDataModel")
        if isinstance(payload, dict) and isinstance(payload.get("value"), dict):
            data.update(payload["value"])
    return data


def _bound_text(value: Any, data: dict, depth: int = 0) -> str:
    """A Text's real string: the literal, or the value its @path points at."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, dict) and depth < 6:
        path = clean_text(value.get("@path"), 200)
        if not path:
            return ""
        cur: Any = data
        for part in [p for p in path.split("/") if p]:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return ""
        if isinstance(cur, str):
            return cur
        if isinstance(cur, (int, float)) and not isinstance(cur, bool):
            return str(cur)
    return ""


def is_thin(messages: Any, summary: Any = "") -> bool:
    """True when a model-written answer shows a title but not the answer.

    Seen in task `1ad62c984c` ("지금 주식 이슈가 뭐야?"): the model sent
    `{"title": "현재 주요 주식 이슈"}` with no blocks, so the card was one
    9-character heading over nothing while `summary` held the whole answer.

    Thin means no Card/List/Button component, and either a single Text or less
    than THIN_TEXT_CHARS of text in total, while `summary` carries at least
    ANSWER_TEXT_CHARS — the answer exists, just not on the card.  A short
    answer whose summary is short too is left alone, and so is a substantial
    paragraph the model wrote as one Text.
    """
    comps = _components_of(messages)
    if not comps:
        return True
    if any(c.get("component") in STRUCTURE for c in comps):
        return False
    data = _data_of(messages)
    texts = [t for t in (clean_text(_bound_text(c.get("text"), data), MAX_TEXT)
                         for c in comps if c.get("component") == "Text") if t]
    if not texts:
        return True
    total = sum(len(t) for t in texts)
    body = clean_text(summary, MAX_TOTAL_TEXT)
    if len(body) < ANSWER_TEXT_CHARS:
        return False
    return len(texts) <= 1 or total < THIN_TEXT_CHARS


def from_blocks(spec: dict, surface: str) -> list[dict]:
    """The simplified vocabulary the model is asked for.

    {"title": "...", "blocks": [
        {"type": "heading",  "text": "..."},
        {"type": "text",     "text": "..."},
        {"type": "caption",  "text": "..."},
        {"type": "badge",    "text": "..."},
        {"type": "divider"},
        {"type": "kv",    "items": [{"label": "가격", "value": "4,500원"}]},
        {"type": "list",  "items": ["...", "..."]},
        {"type": "card",  "title": "...", "items": ["..."]},
        {"type": "buttons", "items": [{"label": "...", "openUrl": "https://..."}]},
    ]}
(also accepted: "sections"/"items" as aliases of "blocks")
    """
    b = _Builder()
    kids: list[str] = []
    title = clean_text(spec.get("title") or spec.get("heading"), 120)
    if title:
        kids.append(b.text(title, style="h2") or "")
    head_only = list(kids)  # a title with no block under it is not an answer
    blocks = spec.get("blocks") or spec.get("sections") or spec.get("items")
    if isinstance(blocks, str):
        blocks = [{"type": "text", "text": blocks}]
    if not isinstance(blocks, list):
        return []
    for raw in blocks[:40]:
        if isinstance(raw, str):
            raw = {"type": "text", "text": raw}
        if not isinstance(raw, dict):
            continue
        typ = clean_text(raw.get("type") or raw.get("kind"), 20).lower()
        if typ in ("heading", "title", "h1", "h2", "h3"):
            style = "h2" if typ in ("heading", "title", "h1") else typ
            kids.append(b.text(raw.get("text") or raw.get("title"), style=style) or "")
        elif typ in ("text", "paragraph", "body", "summary"):
            kids.append(b.text(raw.get("text"), variant="body") or "")
        elif typ in ("caption", "note", "footer"):
            kids.append(b.text(raw.get("text"), variant="caption") or "")
        elif typ in ("badge", "chip", "tag"):
            kids.append(b.badge(raw.get("text")) or "")
        elif typ in ("divider", "line", "hr"):
            kids.append(b.divider())
        elif typ in ("kv", "facts", "table", "rows"):
            rows = raw.get("items") or raw.get("rows") or []
            rkids = []
            for row in rows[:MAX_ITEMS]:
                if isinstance(row, dict):
                    lab = row.get("label") or row.get("key") or row.get("name")
                    val = row.get("value") or row.get("val")
                elif isinstance(row, (list, tuple)) and len(row) >= 2:
                    lab, val = row[0], row[1]
                else:
                    continue
                k = b.kv(lab, val)
                if k:
                    rkids.append(k)
            if rkids:
                kids.append(b.box("Column", rkids, justify="start"))
        elif typ in ("list", "items", "bullets"):
            items = raw.get("items") or []
            li = []
            for it in items[:MAX_ITEMS]:
                if isinstance(it, dict):
                    it = it.get("text") or it.get("title") or it.get("value")
                c = b.text(("• " + clean_text(it, 300)) if clean_text(it) else "", bind=True, limit=400)
                if c:
                    li.append(c)
            if li:
                kids.append(b.box("List", li, direction="vertical"))
        elif typ in ("card", "box"):
            ckids = []
            ct = clean_text(raw.get("title"), 120)
            if ct:
                ckids.append(b.text(ct, style="h3") or "")
            for it in (raw.get("items") or [])[:MAX_ITEMS]:
                if isinstance(it, dict):
                    it = it.get("text") or it.get("value")
                c = b.text(it, bind=False, limit=400)
                if c:
                    ckids.append(c)
            if ckids:
                inner = b.box("Column", ckids, justify="start")
                cid = b.new_id("card")
                b.parts.append({"id": cid, "component": "Card", "child": inner})
                kids.append(cid)
        elif typ in ("buttons", "actions", "links"):
            bk = []
            for it in (raw.get("items") or raw.get("buttons") or [])[:6]:
                if not isinstance(it, dict):
                    continue
                label = it.get("label") or it.get("text") or it.get("title")
                act = _action(it.get("action")) if isinstance(it.get("action"), dict) else None
                if not act and (it.get("openUrl") or it.get("url")):
                    act = _action({"event": {"name": "openUrl",
                                             "context": {"url": it.get("openUrl") or it.get("url")}}})
                if not act and (it.get("runGoal") or it.get("goal")):
                    act = _action({"event": {"name": "runGoal",
                                             "context": {"goal": it.get("runGoal") or it.get("goal")}}})
                if not act and it.get("copyText"):
                    act = _action({"event": {"name": "copyText",
                                             "context": {"text": it.get("copyText")}}})
                c = b.button(label, act) if act else None
                if c:
                    bk.append(c)
            if bk:
                kids.append(b.box("Row", bk, justify="start"))
    if not kids or all(k in head_only for k in kids):
        return []   # title only: build() falls back to from_answer(summary)
    return _clamp_total(b.messages(surface, kids, title))


def from_answer(summary: Any, url: str = "", title: str = "", surface: str = SURFACE_DEFAULT) -> list[dict]:
    """The always-available answer card: summary + the page it came from."""
    text = clean_text(summary, 1500)
    link = safe_url(url)
    page = clean_text(title, 120)
    if not text and not link:
        return []
    b = _Builder()
    kids: list[str] = []
    if page:
        kids.append(b.text(page, style="h2") or "")
    if text:
        kids.append(b.text(text, bind=True, limit=1500) or "")
    if link:
        kids.append(b.divider())
        host = ""
        try:
            host = urlsplit(link).hostname or ""
        except Exception:
            host = ""
        kids.append(b.box("Row", [
            b.text(link if len(link) <= 90 else link[:88] + "…", variant="caption", limit=200) or "",
            b.button("열기", {"event": {"name": "openUrl", "context": {"url": link}}}) or "",
        ], justify="spaceBetween", align="center"))
        kids.append(b.button("이 페이지에서 이어서", {
            "event": {"name": "runGoal",
                      "context": {"goal": "이 페이지에서 이어서: " + (page or host)}}},
            variant="default") or "")
    if not kids:
        return []
    return _clamp_total(b.messages(surface, kids, page))


# ---------------------------------------------------------------- validation
def sanitize_messages(raw: Any, surface: str = SURFACE_DEFAULT) -> list[dict]:
    """Accept a model-written v1.0 message array and keep only what is safe."""
    if not isinstance(raw, list):
        return []
    surfaces: dict[str, dict] = {}
    order: list[str] = []
    data: dict[str, Any] = {}
    for msg in raw[:MAX_MESSAGES]:
        if not isinstance(msg, dict):
            continue
        if "createSurface" in msg and isinstance(msg["createSurface"], dict):
            sid = _surface_id(msg["createSurface"].get("surfaceId")) or surface
            if sid in surfaces:
                continue
            surfaces[sid] = {"components": [], "meta": {}}
            order.append(sid)
            dm = msg["createSurface"].get("dataModel")
            if dm is not None:
                data[sid] = _data_model(dm)
        elif "updateComponents" in msg and isinstance(msg["updateComponents"], dict):
            sid = _surface_id(msg["updateComponents"].get("surfaceId"))
            if sid not in surfaces:
                continue
            cells = msg["updateComponents"].get("components")
            if not isinstance(cells, list):
                continue
            used = {c["id"] for c in surfaces[sid]["components"]}
            for i, c in enumerate(cells[:MAX_COMPONENTS]):
                cid = _id((c or {}).get("id") if isinstance(c, dict) else None,
                          "x%d" % (len(used) + 1), used)
                comp = _component(c, cid, used, surfaces[sid]["meta"])
                if not comp:
                    continue
                surfaces[sid]["components"] = [x for x in surfaces[sid]["components"]
                                               if x["id"] != cid] + [comp]
        elif "updateDataModel" in msg and isinstance(msg["updateDataModel"], dict):
            sid = _surface_id(msg["updateDataModel"].get("surfaceId"))
            if sid not in surfaces:
                continue
            path = _ptr(msg["updateDataModel"].get("path") or "/") or "/"
            value = _data_model(msg["updateDataModel"].get("value"))
            if path == "/":
                data[sid] = value if isinstance(value, dict) else {"value": value}
            else:
                root = data.setdefault(sid, {})
                if isinstance(root, dict):
                    root[path.lstrip("/").replace("/", "_")] = value
        elif "deleteSurface" in msg and isinstance(msg["deleteSurface"], dict):
            sid = _surface_id(msg["deleteSurface"].get("surfaceId"))
            surfaces.pop(sid, None)
            if sid in order:
                order.remove(sid)
    out: list[dict] = []
    for sid in order:
        comps = surfaces[sid]["components"]
        if not comps:
            continue
        comps = _fix_graph(comps)
        if not comps:
            continue
        for c in comps:
            m = surfaces[sid]["meta"].get(c["id"])
            if m and not c.get("@metadata"):
                c["@metadata"] = {"extensions": {"baKr": m}}
        out.append({"version": PROTOCOL_VERSION,
                    "createSurface": {"surfaceId": sid, "catalogId": CATALOG_ID}})
        out.append({"version": PROTOCOL_VERSION,
                    "updateComponents": {"surfaceId": sid, "components": comps[:MAX_COMPONENTS]}})
        out.append({"version": PROTOCOL_VERSION,
                    "updateDataModel": {"surfaceId": sid,
                                        "path": "/", "value": data.get(sid) or {}}})
    return out[:MAX_MESSAGES]


def build(summary: Any, url: str = "", title: str = "", raw: Any = None,
          surface: str = SURFACE_DEFAULT) -> list[dict]:
    """Model output -> v1.0 messages, always with a usable answer.

    1. a model-written v1.0 message array (validated, nothing trusted)
    2. the simplified block vocabulary
    3. a card built from the summary + the page it was read from
    """
    sid = _surface_id(surface) or SURFACE_DEFAULT
    if isinstance(raw, str):
        s = raw.strip()
        raw = None
        if s[:1] in ("[", "{"):
            try:
                raw = json.loads(s)
            except Exception:
                raw = None
    attempts: list[list[dict]] = []
    if isinstance(raw, dict):
        inner = raw.get("messages")
        if isinstance(inner, list):
            attempts.append(sanitize_messages(inner, sid))
        if any(k in raw for k in ("createSurface", "updateComponents", "updateDataModel", "deleteSurface")):
            attempts.append(sanitize_messages([raw], sid))
        if any(k in raw for k in ("title", "blocks", "sections", "items")):
            attempts.append(from_blocks(raw, sid))
    elif isinstance(raw, list):
        attempts.append(sanitize_messages(raw, sid))
    for msgs in attempts:
        if not msgs:
            continue
        if is_thin(msgs, summary):
            # a title over an empty body: the summary + page card is the answer
            continue
        return msgs
    return from_answer(summary, url, title, sid)


def scrub_tree(value: Any, scrubber) -> Any:
    """Apply the agent's secret scrubber to every string, keys included."""
    if isinstance(value, str):
        return scrubber(value)
    if isinstance(value, dict):
        return {scrubber(k) if isinstance(k, str) else k: scrub_tree(v, scrubber)
                for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_tree(v, scrubber) for v in value]
    return value
