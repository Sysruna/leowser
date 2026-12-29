"""OpenAI-compatible LLM endpoint browser-control agent — multi-session edition.

FastAPI service that drives headless Chromium with Playwright and an
OpenAI-compatible LLM (gpt-4o-mini).

Two kinds of caller
  * member  — Authorization: Bearer $AGENT_TOKEN. Sees and controls only the
              tasks of the one session_id it sends.
  * owner   — the same bearer plus X-Master-Token: $MASTER_TOKEN. Sees every
              session, every task, every screenshot, and may stop any of them.

A session_id gets its own persistent Playwright BrowserContext, so cookies,
logins, cache and open page never mix between people. Contexts are capped and
idle ones are swept by the worker loop even when no task arrives.

2.3.3 refuses a session id that names no agent (a bare "agent-") with a clear
400 instead of filing those tasks in one nameless session, keeps a agent name
written in Korean in the session id, and always records why a task failed: the
last step, the last error, or the exception is written to `error`.

2.4.2 retries a model turn while the gateway itself is failing (502/503/504,
429, a timeout or a dropped connection, up to four tries with a short backoff)
instead of ending the task on the first bad answer, and when every try fails it
keeps the session's browser context so running the same goal again continues
from where it stopped.  The goal masker also stopped eating ordinary words:
`이름` labelled by a page part (`링크 이름`, `버튼 이름`) or followed by an adverb
(`이름을 모두 알려`) is no longer turned into ***.

2.4 answers with A2UI v1.0: `finish` may carry a structured answer (`a2ui`),
and every finished task also gets `task["a2ui"]` — v1.0 messages
(createSurface / updateComponents / updateDataModel) built and validated by
`agent/a2ui.py`, so the mini-app renders a card, a key/value summary, a list
and follow-up buttons instead of one run of text. When the model only gives a
summary, the card is built from that summary and the last page it read; the
plain `result` stays exactly as before.

2.3 stores and reports every goal with passwords, phone numbers, resident and
card numbers, birth dates and name-labelled values masked as ***; the original
text stays only in memory for the model, and {{vault:...}} tags are untouched.

2.2 watches the whole context, not one page: a popup or tab the site opens is
adopted and reported, iframe elements are numbered f<frame>:<n> and can be
clicked and read like main-page ones, and an action that changes nothing twice
is refused instead of being repeated until the step budget runs out.

Endpoints
  POST /tasks                       {goal, session_id, actor_label, skill, max_steps} -> {id, status}
  GET  /tasks?session_id=...        that session's tasks (member)
  GET  /tasks?all=1                 every session's tasks (owner only)
  GET  /tasks/{id}?session_id=...   status + step log
  GET  /tasks/{id}/screenshot       latest JPEG
  POST /tasks/{id}/stop             ask a running task to stop
  GET  /sessions                    session summary (owner only)
  POST /sessions/{sid}/close        close that session's open BrowserContext (owner)
  POST /sessions/close-idle         close every context idle >= idle_sec (owner)
  GET  /skills                      loaded skills
  POST /skills                      create/replace one JSON skill (owner)
  DELETE /skills/{name}             remove one JSON skill (owner)
  GET  /watches[?all=1]             recurring watches (own; owner may audit all)
  POST /watches                     create a watch
  PATCH /watches/{id}               enable/disable, rename, change interval
  DELETE /watches/{id}              remove a watch
  POST /watches/{id}/run            run it now
  GET  /vault                       the caller's vault items (masked only)
  POST /vault                       create/update an item
  DELETE /vault/{id}                delete an item
  GET  /report                      plain-text report (owner only)
  POST /maintenance/mask-goals      mask goals already stored (owner only)
  GET  /health                      public: {ok, busy, sessions, skills, ...}

Skills live in $DATA_DIR/skills/*.json (seeded from the image's skills folder on
first start) and are re-read when their files change, so a skill written through
the API is live on the next request without a rebuild.

The vault stores one AES-256-GCM-encrypted file per person under
$DATA_DIR/vault/<user_key>.enc. The person key is set by the mini-app backend
from the app-provided X-User hash (X-Vault-User / X-User-Key headers), never by
the page, and no endpoint lists or decrypts another person's vault. Values are
decrypted only inside the browser input step that uses {{vault:id:field}} and
every log line keeps the placeholder instead of the value.
"""

import base64
import hashlib
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import requests
from fastapi import Body, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from privacy import mask_goal, scrub_values
import a2ui as a2ui_mod

try:  # the image installs cryptography; tests run without it too
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_AES = True
except Exception:  # pragma: no cover - only when the wheel is missing
    AESGCM = None  # type: ignore
    HAVE_AES = False

LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini")
AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "")
MASTER_TOKEN = os.environ.get("MASTER_TOKEN", "")
MAX_STEPS = int(os.environ.get("MAX_STEPS", "20"))
SESSION_IDLE_SEC = int(os.environ.get("SESSION_IDLE_SEC", "1800"))
MAX_CONTEXTS = int(os.environ.get("MAX_CONTEXTS", "6"))
DATA = Path(os.environ.get("DATA_DIR", "/data"))
SEED_SKILLS_DIR = Path(__file__).parent / "skills"
SKILLS_DIR = Path(os.environ.get("SKILLS_DIR", str(DATA / "skills")))
VAULT_DIR = DATA / "vault"
WATCHES_FILE = DATA / "watches.json"
(DATA / "tasks").mkdir(parents=True, exist_ok=True)
SKILLS_DIR.mkdir(parents=True, exist_ok=True)
VAULT_DIR.mkdir(parents=True, exist_ok=True)


def seed_skills() -> None:
    """Put the image's built-in skills into the writable skills folder once.

    Skills used to live on a read-only bind mount, so the master could not add
    or edit one without a rebuild. The active folder is now under $DATA_DIR
    (a real volume); the image's copy only seeds what is not there yet, so a
    deleted skill does not come back on the next container start.
    """
    try:
        for p in sorted(SEED_SKILLS_DIR.glob("*.json")):
            dst = SKILLS_DIR / p.name
            if not dst.exists():
                shutil.copyfile(p, dst)
    except Exception:
        pass


seed_skills()

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36")

# ---------------------------------------------------------------- bypass routes
# 2.5.0 adds route selection: direct (the 190 IP), tor (local SOCKS5 daemon in
# this same container) and vpn (an operator-supplied HTTP/SOCKS proxy via
# BA_VPN_PROXY or a per-request `proxy`).  `auto` starts direct and, when a site
# answers 403 / a bot or Cloudflare challenge / a region block / a timeout,
# rebuilds the session's BrowserContext on the bypass route and retries.  The
# SSRF guard below stays in force on every route: a private host is refused
# before a request can leave, whatever proxy sits underneath it.
ROUTE_CHOICES = ("auto", "direct", "tor", "vpn")
DEFAULT_ROUTE = (os.environ.get("BA_DEFAULT_ROUTE", "auto") or "auto").strip().lower()
if DEFAULT_ROUTE not in ROUTE_CHOICES:
    DEFAULT_ROUTE = "auto"
TOR_SOCKS = (os.environ.get("BA_TOR_SOCKS", "socks5://127.0.0.1:9050") or
             "socks5://127.0.0.1:9050").strip()
TOR_CONTROL_HOST = (os.environ.get("BA_TOR_CONTROL_HOST", "127.0.0.1") or
                    "127.0.0.1").strip()
TOR_CONTROL_PORT = int(os.environ.get("BA_TOR_CONTROL_PORT", "9051") or "9051")
TOR_CONTROL_PASSWORD = os.environ.get("BA_TOR_CONTROL_PASSWORD", "")
VPN_PROXY = (os.environ.get("BA_VPN_PROXY", "") or "").strip()
MAX_BYPASS = max(0, min(int(os.environ.get("BA_MAX_BYPASS", "2") or "2"), 5))

SSRF_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "0.0.0.0/8", "100.64.0.0/10", "224.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]
_BLOCK_CACHE: dict[str, tuple[float, bool]] = {}
_BLOCK_LOCK = threading.Lock()
_CAP_CACHE: dict[str, Any] = {"t": 0.0, "tor": False, "torctl": False, "vpn": False}
_CAP_LOCK = threading.Lock()


def is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified):
        return True
    return any(ip.version == net.version and ip in net for net in SSRF_NETS)


def host_blocked(host: str) -> bool:
    """True for loopback/LAN/link-local hosts, literal or through DNS."""
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
             "metadata", "metadata.google.internal") or h.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(h)
        return is_private_ip(h)
    except ValueError:
        pass
    now = time.time()
    with _BLOCK_LOCK:
        hit = _BLOCK_CACHE.get(h)
        if hit and now - hit[0] < 60:
            return hit[1]
    blocked = False
    try:
        infos = socket.getaddrinfo(h, None)
        addrs = [str(x[4][0]) for x in infos if x and x[4]]
        if addrs and any(is_private_ip(a) for a in addrs):
            blocked = True
    except Exception:
        blocked = False
    with _BLOCK_LOCK:
        _BLOCK_CACHE[h] = (now, blocked)
    return blocked


def check_public_url(url: str) -> str:
    """Refuse a non-http(s) or internal target before it reaches any route."""
    u = str(url or "").strip()
    if not re.match(r"^https?://", u, re.I):
        raise ValueError("blocked: only http(s) urls")
    try:
        parts = urlsplit(u)
    except Exception:
        raise ValueError("blocked: bad url")
    host = (parts.hostname or "").strip()
    if not host:
        raise ValueError("blocked: url has no host")
    if host_blocked(host):
        raise ValueError("blocked: internal/private address not allowed (%s)" % host[:60])
    return u


def request_url_allowed(url: str) -> bool:
    """Context-level guard: also stops redirects/subresources to internal hosts."""
    u = str(url or "").strip()
    if not re.match(r"^(https?|wss?)://", u, re.I):
        return True           # data:, blob:, about:, chrome:// are not network egress
    try:
        parts = urlsplit(u)
        host = (parts.hostname or "").strip()
        return bool(host) and not host_blocked(host)
    except Exception:
        return False


def _playwright_guard(route) -> None:
    try:
        allowed = request_url_allowed(route.request.url)
    except Exception:
        allowed = True
    if allowed:
        try:
            route.continue_()
        except Exception:
            pass
    else:
        try:
            route.abort("blockedbyclient")
        except Exception:
            pass


def _parse_hostport(url: str, default_port: int) -> tuple[str, int] | None:
    s = str(url or "").strip()
    if not s:
        return None
    m = re.match(r"^[a-z0-9+.-]+://(?:[^@/]*@)?(\[[^\]]+\]|[^/:]+)(?::(\d+))?", s, re.I)
    if not m:
        m = re.match(r"^(\[[^\]]+\]|[^/:]+)(?::(\d+))?", s)
    if not m:
        return None
    host = m.group(1).strip("[]")
    port = int(m.group(2)) if m.group(2) else default_port
    return host, port


def _tcp_probe(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def tor_ready(force: bool = False) -> bool:
    hp = _parse_hostport(TOR_SOCKS, 9050)
    return bool(hp) and _tcp_probe(hp[0], hp[1], 0.4)


def tor_control_ready() -> bool:
    return _tcp_probe(TOR_CONTROL_HOST, TOR_CONTROL_PORT, 0.4)


def vpn_ready() -> bool:
    if not VPN_PROXY:
        return False
    hp = _parse_hostport(VPN_PROXY, 1080)
    return bool(hp) and _tcp_probe(hp[0], hp[1], 0.4)


def bypass_capabilities() -> dict:
    tor = tor_ready()
    ctl = tor_control_ready() if tor else False
    vpn = vpn_ready()
    routes = ["direct"]
    if tor:
        routes.append("tor")
    if vpn:
        routes.append("vpn")
    return {"torReady": bool(tor), "torControlReady": bool(ctl),
            "vpnReady": bool(vpn), "bypassRoutes": routes,
            "defaultRoute": DEFAULT_ROUTE}


def tor_control(command: str, timeout: float = 2.5) -> bool:
    """Send one command to Tor's ControlPort (AUTHENTICATE then command)."""
    try:
        sock = socket.create_connection((TOR_CONTROL_HOST, TOR_CONTROL_PORT),
                                        timeout=timeout)
    except Exception:
        return False
    try:
        sock.settimeout(timeout)
        f = sock.makefile("rwb")
        auth = "AUTHENTICATE"
        if TOR_CONTROL_PASSWORD:
            pw = TOR_CONTROL_PASSWORD.replace("\\", "\\\\").replace('"', '\\"')
            auth += ' "%s"' % pw
        f.write((auth + "\r\n").encode("utf-8"))
        f.flush()
        line = f.readline()
        if not line.startswith(b"250"):
            return False
        if not command:
            return True
        f.write((command + "\r\n").encode("utf-8"))
        f.flush()
        line = f.readline()
        try:
            f.write(b"QUIT\r\n")
            f.flush()
        except Exception:
            pass
        return line.startswith(b"250")
    except Exception:
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


def tor_newnym(timeout: float = 2.5) -> bool:
    return tor_control("SIGNAL NEWNYM", timeout=timeout)


# Pages that answer by refusing the client rather than by content.  The title
# and body patterns are kept narrow: an ordinary login page that merely embeds
# an invisible reCAPTCHA badge must not be mistaken for a block.
BLOCK_TITLE_RX = re.compile(
    r"(just a moment|attention required|checking your browser|cf-challenge|"
    r"access denied|access to this page has been denied|403 forbidden|"
    r"verify you are human|security check|request blocked|you have been blocked|"
    r"자동화된 요청|비정상적인 접근)", re.I)
BLOCK_BODY_SIGNALS = [
    ("cloudflare_challenge", re.compile(
        r"(just a moment\.\.\.|attention required!?\s*\|\s*cloudflare|"
        r"cf-browser-verification|cf-challenge|checking your browser before accessing|"
        r"verify you are human|enable javascript and cookies to continue|"
        r"challenges\.cloudflare\.com|/cdn-cgi/challenge-platform|"
        r"cf_chl_opt|__cf_chl)", re.I)),
    ("bot_block", re.compile(
        r"(access denied|you have been blocked|request blocked|"
        r"access to this page has been denied|automated (access|requests) (are )?(detected|blocked)|"
        r"자동화된 요청으로|비정상적인 접근이|로봇이 아닙니다)", re.I)),
    ("region_block", re.compile(
        r"(not available in your (country|region)|unavailable in your region|"
        r"isn't available in your (country|region)|지역에서는 (서비스|이용)|"
        r"해당 국가에서는|지원하지 않는 지역|서비스.?를 이용하실 수 없|"
        r"geo.?block|country not supported)", re.I)),
]
BLOCK_ERR_RX = re.compile(
    r"(timeout|timed out|err_timed_out|err_connection_timed_out|err_connection_reset|"
    r"err_connection_closed|err_connection_refused|err_name_not_resolved|"
    r"err_proxy|err_socks|err_tunnel|navigation timeout)", re.I)


def detect_block_text(title: str = "", body: str = "", url: str = "",
                      status: int = 0) -> str:
    try:
        code = int(status or 0)
    except Exception:
        code = 0
    if code in (403, 429, 451):
        return "http_%d" % code
    t = title if isinstance(title, str) else ""
    b = body if isinstance(body, str) else ""
    u = url if isinstance(url, str) else ""
    if t and BLOCK_TITLE_RX.search(t[:200]):
        return "block_title"
    hay = (t[:200] + "\n" + b[:4000] + "\n" + u[:300])
    for name, rx in BLOCK_BODY_SIGNALS:
        if rx.search(hay):
            return name
    return ""


def page_block_reason(page, status: int = 0) -> str:
    title = ""
    body = ""
    url = ""
    try:
        t = page.title()
        title = t if isinstance(t, str) else ""
    except Exception:
        pass
    try:
        u = page.url
        url = u if isinstance(u, str) else ""
    except Exception:
        pass
    try:
        b = page.evaluate("() => (document.body ? document.body.innerText.slice(0, 3000) : '')")
        body = b if isinstance(b, str) else ""
        if not body:
            b = page.inner_text("body")[:3000]
            body = b if isinstance(b, str) else ""
    except Exception:
        try:
            b = page.inner_text("body")[:3000]
            body = b if isinstance(b, str) else ""
        except Exception:
            pass
    return detect_block_text(title, body, url, status)


def block_from_error(exc: Exception) -> str:
    msg = str(exc)
    if BLOCK_ERR_RX.search(msg):
        return "timeout" if re.search(r"time", msg, re.I) else "network_error"
    return ""


def normalize_route(value: Any, default: str = "") -> str:
    r = str(value or "").strip().lower()
    if r in ROUTE_CHOICES:
        return r
    return default


def clean_proxy_url(value: Any) -> tuple[str, str]:
    """Validate an optional per-request proxy URL; ('', '') when absent."""
    s = str(value or "").strip()
    if not s:
        return "", ""
    if len(s) > 500 or any(ch in s for ch in "\r\n\t "):
        return "", "proxy_bad"
    parts = urlsplit(s)
    if parts.scheme.lower() not in ("http", "https", "socks5", "socks5h", "socks4") \
            or not parts.hostname:
        return "", "proxy_bad"
    if not parts.port:
        return "", "proxy_bad"
    return s, ""


def proxy_settings(proxy_url: str) -> dict | None:
    """Playwright BrowserContext proxy dict from a proxy URL, or None."""
    p = str(proxy_url or "").strip()
    if not p:
        return None
    try:
        parts = urlsplit(p)
    except Exception:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    scheme = parts.scheme.lower().replace("socks5h", "socks5")
    port = parts.port or (1080 if scheme.startswith("socks") else 8080)
    cfg = {"server": "%s://%s:%d" % (scheme, parts.hostname, port)}
    if parts.username:
        cfg["username"] = unquote(parts.username)
        cfg["password"] = unquote(parts.password or "")
    return cfg


def route_proxy_settings(route: str, proxy: str | None = None) -> dict | None:
    if route == "tor":
        return proxy_settings(TOR_SOCKS)
    if route == "vpn":
        return proxy_settings((proxy or VPN_PROXY or "").strip())
    return None


app = FastAPI(title="browser-agent")
LOCK = threading.Lock()
TASKS: dict[str, dict] = {}
QUEUE: "queue.Queue[str]" = queue.Queue()
BUSY: dict[str, Any] = {"id": None, "session": None, "started": None}
VERSION = "2.6.5-content-parts"

# A goal is executed from memory and stored masked.  These two dicts are the
# only place the original text lives; they are never written to disk and are
# dropped as soon as the task finishes.
RAW_GOALS: dict[str, str] = {}
RAW_SECRETS: dict[str, list] = {}


def model_goal(tid: str, t: dict) -> str:
    """The goal the executing model receives (original when still in memory)."""
    return RAW_GOALS.get(tid) or str(t.get("goal") or "")


# ---------------------------------------------------------------- auth
def caller(authorization: str = Header(default=""),
           x_master_token: str = Header(default="")) -> str:
    """'owner' for a master-token caller, 'member' for a valid bearer, else 401."""
    if not AGENT_TOKEN or authorization != "Bearer " + AGENT_TOKEN:
        raise HTTPException(status_code=401, detail="unauthorized")
    if MASTER_TOKEN and x_master_token and x_master_token == MASTER_TOKEN:
        return "owner"
    return "member"


def require_owner(authorization: str = Header(default=""),
                  x_master_token: str = Header(default="")) -> str:
    role = caller(authorization, x_master_token)
    if role != "owner":
        raise HTTPException(status_code=403, detail="owner only")
    return "owner"


def clean_sid(raw: str | None) -> str:
    """A safe session id, keeping a agent name even when it is Korean.

    The id is only a key and a label, so letters/digits of any script are kept:
    `agent-worker-1` used to be scrubbed to `agent-`, which is how a caller that
    followed our own example ended up in the nameless session this build blocks.
    """
    s = re.sub(r"[^\w.:-]", "", (raw or "").strip())[:80]
    return s or "legacy"


SESSION_HINT = "Please provide a non-empty agent session_id (e.g., agent-worker-1)"


def session_error(raw: str | None, provided: bool = True) -> str:
    """Why this session id cannot be used, or "".

    A bare `agent-` (the prefix with no agent name) is refused: those tasks
    were filed in one nameless session, so different callers shared page state
    and could not find their own runs. An id the caller sent explicitly but left
    blank is refused the same way; a caller that sends no field at all keeps the
    old `legacy` session.
    """
    s = str(raw or "").strip()
    if provided and not s:
        return SESSION_HINT
    if re.fullmatch(r"(?i)(?:agent|session)[-_.:]*", s):
        return SESSION_HINT
    return ""


def clean_label(raw: str) -> str:
    s = re.sub(r"[\r\n\t]+", " ", (raw or "")).strip()[:40]
    return s


# ---------------------------------------------------------------- audit hints
# Advisory only: it marks a task in the master view so a human can look closer.
# It never blocks a task, and a flag is a hint, not a verdict.
RISK_RULES = [
    ("개인키·지갑키", r"(프라이빗\s*키|private\s*key|시드\s*구절|seed\s*phrase|mnemonic|"
                    r"지갑.{0,8}키|wallet.{0,10}(key|phrase)|keystore)"),
    ("자격증명 수집", r"(아이디.{0,6}(비번|비밀번호)|로그인\s*정보|계정.{0,6}비밀번호|"
                    r"탈취|빼내|빼와|추출.{0,6}(쿠키|토큰)|쿠키.{0,4}(덤프|export)|"
                    r"password.{0,10}(dump|list|steal))"),
    ("결제정보", r"(카드\s*번호|cvc|신용카드.{0,8}번호|card\s*number|주민등록번호)"),
]


def risk_flags(goal: str) -> list:
    hits = []
    low = (goal or "").lower()
    for name, pat in RISK_RULES:
        if re.search(pat, low, re.I):
            hits.append(name)
    return hits


# ---------------------------------------------------------------- storage
def save(t: dict) -> None:
    t["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    d = DATA / "tasks" / t["id"]
    d.mkdir(parents=True, exist_ok=True)
    meta = {k: v for k, v in t.items() if k not in ("shot",)}
    tmp = (d / "task.json.tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    tmp.replace(d / "task.json")


def load_all() -> None:
    for d in sorted((DATA / "tasks").glob("*/task.json")):
        try:
            t = json.loads(d.read_text(encoding="utf-8"))
            if t.get("status") in ("running", "queued"):
                t["status"] = "failed"
                t["error"] = "agent restarted"
            t.setdefault("session_id", "legacy")
            t.setdefault("actor_label", "")
            t.setdefault("role", "member")
            t.setdefault("flags", [])
            TASKS[t["id"]] = t
        except Exception:
            continue


load_all()


def public_url() -> str:
    for name in ("cloudflared.log",):
        p = DATA / name
        if not p.exists():
            continue
        try:
            txt = p.read_text(errors="ignore")
        except Exception:
            continue
        found = re.findall(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com", txt)
        if found:
            return found[-1]
    return ""


# ---------------------------------------------------------------- skills
SKILL_CACHE: dict[str, Any] = {"stamp": None, "items": {}}


def skills_stamp() -> str:
    try:
        parts = []
        for p in sorted(SKILLS_DIR.glob("*.json")):
            st = p.stat()
            parts.append("%s:%d:%d" % (p.name, st.st_mtime_ns, st.st_size))
        return "|".join(parts)
    except Exception:
        return ""


def load_skills(force: bool = False) -> dict:
    stamp = skills_stamp()
    if not force and SKILL_CACHE["stamp"] == stamp and SKILL_CACHE["items"]:
        return SKILL_CACHE["items"]
    items: dict[str, dict] = {}
    for p in sorted(SKILLS_DIR.glob("*.json")):
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue
        sid = str(raw.get("id") or p.stem).strip().lower()
        sid = re.sub(r"[^a-z0-9_-]", "-", sid)[:40]
        if not sid or not raw.get("system"):
            continue
        items[sid] = {
            "id": sid,
            "name": str(raw.get("name") or sid)[:60],
            "emoji": str(raw.get("emoji") or "🧩")[:8],
            "desc": str(raw.get("desc") or raw.get("description") or "")[:300],
            "system": str(raw.get("system") or ""),
            "steps": [str(s)[:160] for s in (raw.get("steps") or [])][:12],
            "tools": [str(x) for x in (raw.get("tools") or [])][:16],
            "examples": [str(s)[:120] for s in (raw.get("examples") or [])][:6],
            "source": p.name,
        }
    SKILL_CACHE["stamp"] = stamp
    SKILL_CACHE["items"] = items
    return items


def skill_public(s: dict) -> dict:
    out = {k: s[k] for k in ("id", "name", "emoji", "desc", "steps", "tools", "examples")
           if k in s}
    if s.get("route"):
        out["route"] = s["route"]
    return out


# TOOL_NAMES is filled right after the tool schema below (valid_skill uses it at
# request time, so the order of definitions does not matter).
TOOL_NAMES: set = set()


def valid_skill(raw: Any) -> tuple[dict | None, str]:
    """Validate a skill the master wants to save; (clean, "") or (None, why)."""
    if not isinstance(raw, dict):
        return None, "not_an_object"
    sid = re.sub(r"[^a-z0-9_-]", "-", str(raw.get("id") or " ").strip().lower())[:40]
    sid = sid.strip("-")
    if not sid or not re.match(r"^[a-z0-9][a-z0-9_-]{0,39}$", sid):
        return None, "bad_id"
    system = str(raw.get("system") or "").strip()
    if not system:
        return None, "system_required"
    if len(system) > 8000:
        return None, "system_too_long"
    steps = [str(s).strip()[:200] for s in (raw.get("steps") or []) if str(s).strip()][:12]
    tools = [str(t).strip() for t in (raw.get("tools") or []) if str(t).strip()][:16]
    unknown = [t for t in tools if t not in TOOL_NAMES]
    if unknown:
        return None, "unknown_tool:" + ",".join(unknown[:4])
    examples = [str(s).strip()[:200] for s in (raw.get("examples") or []) if str(s).strip()][:6]
    route = normalize_route(raw.get("route"), "")
    clean = {
        "id": sid,
        "name": str(raw.get("name") or sid).strip()[:60] or sid,
        "emoji": (str(raw.get("emoji") or "🧩").strip() or "🧩")[:8],
        "desc": str(raw.get("desc") or raw.get("description") or "").strip()[:300],
        "system": system,
        "steps": steps,
        "tools": tools,
        "examples": examples,
    }
    if route:
        clean["route"] = route
    return clean, ""


def save_skill(clean: dict) -> str:
    """Write one skill JSON atomically; returns the file name."""
    SKILLS_DIR.mkdir(parents=True, exist_ok=True)
    name = clean["id"] + ".json"
    path = SKILLS_DIR / name
    tmp = SKILLS_DIR / ("." + name + ".tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    load_skills(force=True)
    return name


def delete_skill(name: str) -> bool:
    """Remove one skill file. A path never escapes the skills folder."""
    sid = re.sub(r"[^a-z0-9_-]", "-", (name or "").strip().lower())[:40]
    if not sid:
        return False
    path = SKILLS_DIR / (sid + ".json")
    try:
        if path.exists() and path.parent == SKILLS_DIR:
            path.unlink()
            load_skills(force=True)
            return True
    except Exception:
        pass
    return False


# ---------------------------------------------------------------- playbooks
# 2.6.0 adds deterministic playbooks: a JSON list of fixed Playwright steps
# (selectors, fixed flow) executed on the single worker thread WITHOUT any LLM
# call.  The one-stop T-world flow runs stage 1 this way on route=direct and
# only falls back to the LLM browser agent when a playbook step raises.
SEED_PLAYBOOKS_DIR = Path(__file__).parent / "playbooks"
PLAYBOOK_DIR = Path(os.environ.get("PLAYBOOKS_DIR", str(DATA / "playbooks")))
PLAYBOOK_DIR.mkdir(parents=True, exist_ok=True)
PB_CACHE: dict[str, Any] = {"stamp": "", "items": {}}
PB_OPS = ("goto", "wait", "wait_for", "wait_for_url", "fill", "click", "press",
          "scroll", "extract", "extract_links", "fail_if", "assert_text",
          "screenshot")
PB_VAR_TAG = re.compile(r"\{\{\s*var:([A-Za-z0-9_.-]{1,40})\s*\}\}")


class PlaybookError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail


def seed_playbooks() -> None:
    try:
        for p in sorted(SEED_PLAYBOOKS_DIR.glob("*.json")):
            dst = PLAYBOOK_DIR / p.name
            if not dst.exists():
                shutil.copyfile(p, dst)
    except Exception:
        pass


seed_playbooks()


def playbooks_stamp() -> str:
    try:
        parts = []
        for p in sorted(PLAYBOOK_DIR.glob("*.json")):
            st = p.stat()
            parts.append("%s:%d:%d" % (p.name, st.st_mtime_ns, st.st_size))
        return "|".join(parts)
    except Exception:
        return ""


def load_playbooks(force: bool = False) -> dict:
    stamp = playbooks_stamp()
    if not force and PB_CACHE["stamp"] == stamp and PB_CACHE["items"]:
        return PB_CACHE["items"]
    items: dict[str, dict] = {}
    for p in sorted(PLAYBOOK_DIR.glob("*.json")):
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue
        pid = re.sub(r"[^a-z0-9_-]", "-", str(raw.get("id") or p.stem).strip().lower())[:40]
        steps = raw.get("steps")
        if not pid or not isinstance(steps, list) or not steps:
            continue
        clean_steps = [s for s in steps if isinstance(s, dict) and s.get("op") in PB_OPS]
        if len(clean_steps) != len(steps):
            continue
        route = normalize_route(raw.get("route"), "")
        items[pid] = {
            "id": pid,
            "name": str(raw.get("name") or pid)[:80],
            "desc": str(raw.get("desc") or raw.get("description") or "")[:300],
            "version": raw.get("version") or 1,
            "route": route or "direct",
            "timeout_ms": int(raw.get("timeout_ms") or 30000),
            "vars": [str(v)[:40] for v in (raw.get("vars") or [])][:20],
            "steps": clean_steps,
            "source": p.name,
        }
    PB_CACHE["stamp"] = stamp
    PB_CACHE["items"] = items
    return items


def playbook_public(pb: dict) -> dict:
    return {k: pb[k] for k in ("id", "name", "desc", "version", "route", "steps", "vars") if k in pb}


def pb_resolve_vars(text: Any, vars_: dict) -> str:
    def repl(m):
        k = m.group(1)
        if k not in vars_:
            raise PlaybookError("missing_var", k)
        return str(vars_[k])
    return PB_VAR_TAG.sub(repl, str(text if text is not None else ""))


def _pb_text_values(text: str, vault_user: str, used: list) -> str:
    """Resolve {{vault:id:field}} for a fill step (the value never gets logged)."""
    out, missing = vault_fill(text, vault_user, used)
    if missing:
        raise PlaybookError("vault_missing", missing[0])
    return out


def _pb_sel(page, sel: str):
    return page.locator(sel).first


def _pb_step(page, step: dict, vars_: dict, vars_out: dict, vault_user: str,
             used: list, t: dict, tid: str) -> str:
    op = str(step.get("op") or "")
    to = int(step.get("timeout_ms") or 20000)
    if op == "goto":
        url = pb_resolve_vars(step.get("url"), vars_).strip()
        if not re.match(r"^https?://", url):
            raise PlaybookError("bad_url", url[:80])
        check_public_url(url)
        page.goto(url, wait_until=str(step.get("wait_until") or "domcontentloaded"), timeout=to)
        page.wait_for_timeout(int(step.get("settle_ms") or 800))
        return "opened " + url
    if op == "wait":
        page.wait_for_timeout(min(int(step.get("ms") or 500), 15000))
        return "waited %sms" % step.get("ms")
    if op == "wait_for":
        try:
            if step.get("selector"):
                _pb_sel(page, pb_resolve_vars(step["selector"], vars_)).wait_for(
                    state=str(step.get("state") or "visible"), timeout=to)
                return "appeared selector " + str(step["selector"])[:120]
            if step.get("text"):
                page.get_by_text(pb_resolve_vars(step["text"], vars_), exact=False).first.wait_for(
                    state="visible", timeout=to)
                return "appeared text " + str(step["text"])[:80]
        except Exception as e:
            if step.get("optional"):
                return "optional wait skipped: " + str(e)[:120]
            raise PlaybookError("wait_timeout", str(e)[:180])
        return "waited"
    if op == "wait_for_url":
        contains = step.get("contains") or []
        if isinstance(contains, str):
            contains = [contains]
        excludes = step.get("excludes") or []
        if isinstance(excludes, str):
            excludes = [excludes]
        deadline = time.time() + to / 1000.0
        last = ""
        while time.time() < deadline:
            try:
                last = str(page.url or "")
            except Exception:
                last = ""
            ok_c = all(c in last for c in contains)
            ok_e = all(x not in last for x in excludes)
            if ok_c and ok_e:
                return "url ok: " + last[:160]
            page.wait_for_timeout(400)
        raise PlaybookError("url_timeout", last[:180])
    if op == "fill":
        sel = pb_resolve_vars(step.get("selector"), vars_)
        val = pb_resolve_vars(step.get("value"), vars_)
        if "{{vault:" in val or "{{ vault:" in val:
            val = _pb_text_values(val, vault_user, used)
        loc = _pb_sel(page, sel)
        loc.click(timeout=to)
        try:
            loc.fill("")
        except Exception:
            pass
        loc.fill(val)
        page.wait_for_timeout(int(step.get("wait_ms") or 200))
        return "filled %s" % sel[:100]
    if op == "click":
        sel = pb_resolve_vars(step.get("selector"), vars_)
        try:
            _pb_sel(page, sel).click(timeout=to)
        except Exception as e:
            if step.get("optional"):
                return "optional click skipped: " + str(e)[:120]
            raise PlaybookError("click_failed", str(e)[:180])
        page.wait_for_timeout(int(step.get("wait_ms") or 500))
        return "clicked %s" % sel[:100]
    if op == "press":
        page.keyboard.press(str(step.get("key") or "Enter"))
        page.wait_for_timeout(int(step.get("wait_ms") or 500))
        return "pressed " + str(step.get("key"))
    if op == "scroll":
        for _ in range(max(1, min(int(step.get("times") or 1), 8))):
            page.mouse.wheel(0, int(step.get("px") or 700))
            page.wait_for_timeout(350)
        return "scrolled"
    if op == "extract":
        name = str(step.get("name") or "value")
        if step.get("selector"):
            txt = _pb_sel(page, pb_resolve_vars(step["selector"], vars_)).inner_text(timeout=to)
        else:
            txt = page.inner_text("body")
        txt = str(txt or "")
        m = re.search(str(step.get("regex") or ""), txt, re.S | re.I)
        if not m:
            if step.get("optional"):
                vars_out[name] = ""
                return "extract %s: no match (optional)" % name
            raise PlaybookError("parse_missing", name)
        try:
            val = m.group(int(step.get("group") or (1 if m.groups() else 0)))
        except Exception:
            val = m.group(0)
        try:
            cap = int(step.get("max_chars") or 200)
        except (TypeError, ValueError):
            cap = 200
        vars_out[name] = str(val or "").strip()[:max(1, min(cap, 8000))]
        return "extract %s ok" % name
    if op == "extract_links":
        name = str(step.get("name") or "links")
        rows = page.eval_on_selector_all(
            "a[href]",
            "els => els.map(e => ({text: ((e.innerText||e.textContent||'').trim()).replace(/\\s+/g,' ').slice(0,80),"
            " href: e.href}))")
        rx = step.get("href_regex")
        if rx:
            rows = [r for r in rows if re.search(str(rx), str(r.get("href") or ""), re.I)
                    or re.search(str(rx), str(r.get("text") or ""), re.I)]
        vars_out[name] = rows[:80]
        return "extract_links %s: %d" % (name, len(rows[:80]))
    if op == "fail_if":
        body = ""
        try:
            body = page.inner_text("body")
        except Exception:
            pass
        hit = ""
        for txt in (step.get("text_contains") or []):
            if str(txt).lower() in body.lower():
                hit = "text:" + str(txt)
                break
        if not hit:
            for sel in (step.get("selector_exists") or []):
                try:
                    if page.locator(sel).count() > 0:
                        hit = "selector:" + str(sel)
                        break
                except Exception:
                    continue
        if not hit:
            try:
                cur = str(page.url or "")
            except Exception:
                cur = ""
            for part in (step.get("url_contains") or []):
                if str(part) in cur:
                    hit = "url:" + str(part)
                    break
        if hit:
            raise PlaybookError(str(step.get("code") or "blocked"), hit[:180])
        return "fail_if clear"
    if op == "assert_text":
        try:
            body = page.inner_text("body")
        except Exception:
            body = ""
        for txt in (step.get("text_contains") or []):
            if str(txt).lower() not in body.lower():
                raise PlaybookError(str(step.get("code") or "ui_changed"), "missing:" + str(txt)[:80])
        return "assert_text ok"
    if op == "screenshot":
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(step.get("name") or "shot"))[:40]
        data = page.screenshot(type="jpeg", quality=70)
        out_dir = DATA / "tasks" / tid
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / (name + ".jpg")).write_bytes(data)
        t["shot"] = data
        return "screenshot " + name
    raise PlaybookError("unknown_op", op)


def run_playbook_task(tid: str) -> None:
    """Execute a fixed-pattern playbook (no LLM call) on the worker thread."""
    t = TASKS[tid]
    sid = t.get("session_id", "legacy")
    BUSY["id"] = tid
    BUSY["session"] = sid
    BUSY["started"] = time.time()
    t["status"] = "running"
    t["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    save(t)
    pb = load_playbooks().get(str(t.get("playbook") or ""))
    vars_ = dict(t.get("playbook_vars") or {})
    vault_user = str(t.get("vault_user") or "")
    secrets_used: list = []
    vars_out: dict = {}
    requested_route = (normalize_route(t.get("route"), "")
                       or normalize_route((pb or {}).get("route"), "") or "direct")
    task_route = requested_route if requested_route in ROUTE_CHOICES else "direct"
    t["route_requested"] = task_route
    try:
        if not pb:
            raise PlaybookError("unknown_playbook", str(t.get("playbook") or ""))
        if task_route in ("direct", "tor", "vpn") and hasattr(POOL, "set_route"):
            s = POOL.get(sid)
            if isinstance(s, dict) and str(s.get("route") or "direct") != task_route:
                ns = POOL.set_route(sid, task_route, proxy=None)
                if ns:
                    s = ns
        else:
            s = POOL.get(sid)
        page = s["page"]
        t["route_used"] = str(s.get("route") or task_route)
        for n, step in enumerate(pb["steps"], 1):
            if t.get("stop"):
                t["status"] = "stopped"
                t["result"] = "사용자 요청으로 중지되었습니다."
                break
            entry = {"n": n, "action": "pb:" + str(step.get("op") or ""),
                     "detail": "", "ok": True, "obs": "",
                     "url": str(getattr(page, "url", "") or "")[:200],
                     "title": _safe_title(page),
                     "t": time.strftime("%H:%M:%S")}
            try:
                res = _pb_step(page, step, vars_, vars_out, vault_user, secrets_used, t, tid)
                entry["obs"] = scrub(str(res or ""), secrets_used)[:300]
            except PlaybookError as e:
                entry["ok"] = False
                entry["obs"] = scrub(str(e), secrets_used)[:300]
                t["steps"].append(entry)
                raise
            except Exception as e:
                entry["ok"] = False
                entry["obs"] = scrub((type(e).__name__ + ": " + str(e))[:300], secrets_used)
                t["steps"].append(entry)
                raise PlaybookError("step_error", ("%s: " % entry["action"]) + str(e)[:200])
            t["steps"].append(entry)
            save(t)
        if t["status"] != "stopped":
            t["status"] = "done"
            t["result"] = "playbook 완료: " + str(pb.get("id") or "") + " · " + json.dumps(
                {k: vars_out[k] for k in list(vars_out)[:8]}, ensure_ascii=False)[:500]
        t["playbook_result"] = vars_out
    except PlaybookError as e:
        t["status"] = "failed"
        t["error_code"] = e.code
        t["error"] = scrub(("stage1 %s: %s" % (e.code, e.detail))[:300], secrets_used)
        t["result"] = t["error"]
        t["playbook_result"] = vars_out
    except Exception as e:
        t["status"] = "failed"
        t["error_code"] = "exception"
        t["error"] = scrub(str(e)[:300], secrets_used)
        t["result"] = t["error"]
        t["playbook_result"] = vars_out
        t["trace"] = traceback.format_exc()[-1200:]
    finally:
        try:
            if "shot" in t:
                (DATA / "tasks" / tid / "latest.jpg").write_bytes(t["shot"])
            t.pop("shot", None)
        except Exception:
            pass
        if secrets_used:
            for key in ("result", "error", "trace"):
                if t.get(key):
                    t[key] = scrub(t[key], secrets_used)
            for line in t.get("steps", []):
                for k in ("detail", "obs"):
                    if line.get(k):
                        line[k] = scrub(line[k], secrets_used)
        t["ended_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        t["elapsed_sec"] = int(time.time() - (BUSY["started"] or time.time()))
        save(t)
        BUSY["id"] = None
        BUSY["session"] = None
        BUSY["started"] = None


# ---------------------------------------------------------------- llm
TOOLS = [
    {"type": "function", "function": {
        "name": "open_url",
        "description": "Open an absolute http(s) URL in the browser.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string", "description": "absolute URL"},
            "tor_newnym": {"type": "boolean", "description": "rotate the Tor exit IP before opening (when a Tor route is active)"}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "click",
        "description": "Click an interactive element. Use a ref from the CURRENT element list (12, or f2:12 for element 12 inside iframe f2), or the element's visible text.",
        "parameters": {"type": "object", "properties": {
            "ref": {"type": "string", "description": "element number from the list, e.g. 12 or f2:12"},
            "text": {"type": "string", "description": "visible text of the element (used when ref is absent)"}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "type_text",
        "description": "Focus an input (by ref) and type text into it. Set submit=true to press Enter afterwards.",
        "parameters": {"type": "object", "properties": {
            "ref": {"type": "string", "description": "input's number from the list, e.g. 9 or f1:3"},
            "text": {"type": "string"},
            "submit": {"type": "boolean"},
            "clear": {"type": "boolean", "description": "clear the field first (default true)"}},
            "required": ["text"]}}},
    {"type": "function", "function": {
        "name": "press_key",
        "description": "Press a keyboard key on the focused element, e.g. Enter, Tab, Escape, ArrowDown.",
        "parameters": {"type": "object", "properties": {
            "key": {"type": "string"}}, "required": ["key"]}}},
    {"type": "function", "function": {
        "name": "scroll",
        "description": "Scroll the page.",
        "parameters": {"type": "object", "properties": {
            "direction": {"type": "string", "enum": ["down", "up"]},
            "times": {"type": "integer"}}, "required": ["direction"]}}},
    {"type": "function", "function": {
        "name": "extract_text",
        "description": "Read text from the page (optionally from one element ref). Without a ref it also reads every iframe on the page. Returns up to 8000 characters from offset; when more remains the result says how many characters the page has and the offset for the next part.",
        "parameters": {"type": "object", "properties": {
            "ref": {"type": "string", "description": "element number from the list, e.g. 12 or f2:12"},
            "max_chars": {"type": "integer", "description": "how many characters to return (default 2500, max 8000)"},
            "offset": {"type": "integer", "description": "character to start from, to read the next part of a long text"}}, "required": []}}},
    {"type": "function", "function": {
        "name": "search_text",
        "description": "Find a word or phrase anywhere in the page's text (all iframes too) and return the matching lines with the total count. Use this to look for a name or value in a long listing instead of reading the whole page.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "word or phrase to find (case-insensitive)"},
            "limit": {"type": "integer", "description": "how many matching lines to show (default 30, max 60)"}}, "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "list_tabs",
        "description": "List every open tab/popup of this session with its index, title and URL, marking the active one.",
        "parameters": {"type": "object", "properties": {}, "required": []}}},
    {"type": "function", "function": {
        "name": "switch_tab",
        "description": "Switch to another open tab/popup by its index from list_tabs (0 is the first tab). Use it to go back to the page a popup was opened from.",
        "parameters": {"type": "object", "properties": {
            "index": {"type": "integer"}}, "required": ["index"]}}},
    {"type": "function", "function": {
        "name": "wait",
        "description": "Wait a few seconds for the page to load or change.",
        "parameters": {"type": "object", "properties": {
            "seconds": {"type": "number"}}, "required": ["seconds"]}}},
    {"type": "function", "function": {
        "name": "finish",
        "description": "Finish the task. Give the final answer/summary for the user (Korean), and optionally a structured answer for the screen.",
        "parameters": {"type": "object", "properties": {
            "summary": {"type": "string", "description": "what was done and the answer, in Korean"},
            "success": {"type": "boolean"},
            "a2ui": {
                "type": "object",
                "description": "Optional structured answer shown as a card. Use it when the answer has parts: a comparison, prices/items, a list of notices, steps, or next actions. Keep summary as the full plain-text answer as well. blocks must contain the answer body; a title-only answer is discarded.",
                "properties": {
                    "title": {"type": "string", "description": "short heading, e.g. the page or the subject"},
                    "blocks": {"type": "array", "items": {"type": "object"}, "description": "in order"}},
                "required": ["blocks"]}},
        "required": ["summary"]}}},
]

TOOL_NAMES = {t["function"]["name"] for t in TOOLS}

SYSTEM = """You are a browser-control agent running a headless Chromium for a Korean user.
The user's TASK GOAL is given below. Every step you decide only what moves the task toward that goal.
You receive the current page: URL, title, visible text and a numbered list of interactive elements,
plus a screenshot. Work one small step at a time with exactly one tool call, then you will see the result.
Rules:
- The goal is the only thing that matters. Never substitute a different site, and never answer from memory.
- If the goal contains an address (like example.com or https://...), open exactly that address with open_url.
- Do not use a search engine unless the goal asks you to search.
- Use ref numbers from the element list of the CURRENT step; they change every step.
- Type into an input by its ref, then click the search/submit button or set submit=true.
- If a cookie banner, popup or login wall blocks the page, dismiss it or report it; do not ignore it.
- Elements inside an iframe are listed under IFRAMES and numbered f2:15; click, type and read them exactly
  like main-page refs. Information hidden in an iframe (a lookup layer, an address search, an auth form)
  is only reachable through those refs.
- When a click opens a popup or a new tab, you are switched to it automatically and TABS shows every tab.
  Read it, finish what it asks, and use switch_tab to return to the page it was opened from.
- An action whose result says '화면 변화 없음' changed nothing. Do not repeat it; take another route
  (press Enter, another element, open the URL directly, an element inside an iframe). The same action with
  no change twice is refused, so repeating only wastes your steps.
- If you are stuck after two attempts on the same element, try another route (direct URL, keyboard, scrolling).
- Never invent content. Read the actual values with extract_text (or read them in VISIBLE TEXT) and quote them.
- A long page is read in parts: extract_text returns at most 8000 characters, and when more remains it ends with
  "chars N-M of T · more: extract_text(..., offset=M)" — call it again with that offset. To find a word or a
  name anywhere in a long page (a listing of hundreds of files), call search_text(query) once rather than
  raising max_chars again and again: the same max_chars only returns the same first characters.
- After you submit a search, the result titles are already in VISIBLE TEXT. Read them (extract_text with
  max_chars=3000 if needed) and answer. Do not scroll repeatedly hoping for a different page.
- Scrolling is allowed at most once in a row; if one scroll did not reveal what you need, read the text instead.
- Call finish only when the goal's answer is actually on screen and you can state it. In summary, give the
  concrete answer in Korean (the values you read), not a description of what you did.
- finish also takes an optional a2ui object for the screen: {"title": "...", "blocks": [...]}. Blocks, in order:
  {"type":"heading","text":"..."}, {"type":"text","text":"..."}, {"type":"caption","text":"..."},
  {"type":"badge","text":"..."}, {"type":"divider"},
  {"type":"kv","items":[{"label":"가격","value":"4,500원"}]}, {"type":"list","items":["..."]},
  {"type":"card","title":"...","items":["..."]},
  {"type":"buttons","items":[{"label":"사이트 열기","openUrl":"https://..."},{"label":"이어서 검색","runGoal":"..."}]}.
  Use it when the answer has parts (a comparison, prices or items, a list of notices, steps, next actions);
  keep summary as the full answer too. The blocks must carry the answer itself: a title with no block
  under it (or one short heading) is discarded, and the card is rebuilt from summary, so never send
  a2ui with a title only. Never put HTML in these texts.
- If a page is blocked (403, bot check, Cloudflare challenge, region block) or times out, the system may automatically switch the session to a bypass route (Tor/VPN) and retry once; continue from the page it shows. If the goal truly cannot be done, call finish with success=false and say what blocked it in Korean."""


def system_prompt(goal: str, skill: dict | None = None, vault_block: str = "") -> str:
    parts = [SYSTEM]
    if skill:
        parts.append("\n\n=== ACTIVE SKILL: %s (%s) ===\n%s"
                     % (skill.get("name", ""), skill.get("id", ""), skill.get("system", "")))
        if skill.get("steps"):
            parts.append("\nRecommended approach for this skill:\n" +
                         "\n".join("- " + s for s in skill["steps"]))
    if vault_block:
        parts.append(vault_block)
    parts.append("\n\nTASK GOAL (do exactly this):\n" + goal)
    return "".join(parts)


class ModelGatewayError(RuntimeError):
    """The model endpoint kept failing; the page itself is fine."""


# A gateway hiccup (502/503/504/429, a dropped connection, a timeout) is not the
# task's fault, so one turn is retried a few times before it is given up on.
# Longest added wait for one turn: 2+5+8 = 15 s.
LLM_WAITS = (0, 2, 5, 8)
LLM_RETRY_STATUS = (408, 409, 425, 429)


def llm(messages: list, tools: list | None = None) -> dict:
    """One model turn, retried while the gateway itself is failing.

    OpenAI-compatible LLM endpoint answers 502 for a moment when its upstream model hiccups; before
    2.4.2 that single answer ended the whole task (two of eight tasks on
    2026-12-11 died that way and ran fine when the caller retried by hand).
    A gateway still down after every try raises ModelGatewayError, which the
    worker reports without throwing away the session's browser.
    """
    last = ""
    use_tools = TOOLS if tools is None else tools
    for wait in LLM_WAITS:
        if wait:
            time.sleep(wait)
        try:
            r = requests.post(
                LLM_BASE_URL + "/chat/completions",
                headers={"Authorization": "Bearer " + LLM_API_KEY,
                         "Content-Type": "application/json",
                         "User-Agent": UA},
                json={"model": LLM_MODEL, "messages": messages, "tools": use_tools,
                      "tool_choice": "auto", "temperature": 0.2, "max_tokens": 1200},
                timeout=180)
        except requests.Timeout:
            last = "응답 시간 초과"
            continue
        except requests.RequestException as e:
            last = "%s: %s" % (type(e).__name__, str(e)[:120])
            continue
        if r.status_code < 400:
            return r.json()
        if r.status_code in LLM_RETRY_STATUS or r.status_code >= 500:
            last = "%d %s" % (r.status_code, (r.reason or "").strip())
            continue
        r.raise_for_status()          # 401/403/404 will not heal by retrying
    raise ModelGatewayError(
        "모델 게이트웨이 응답 실패 — %d회 시도 후 포기(마지막: %s)"
        % (len(LLM_WAITS), last or "알 수 없음"))


# ---------------------------------------------------------------- browser observation
OUTLINE_JS = r"""() => {
  const out = [];
  const cand = Array.from(document.querySelectorAll(
    'a,button,input,textarea,select,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[contenteditable="true"],summary'));
  let i = 0;
  for (const el of cand) {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    if (r.width < 2 || r.height < 2) continue;
    if (st.visibility === 'hidden' || st.display === 'none' || parseFloat(st.opacity) === 0) continue;
    el.setAttribute('data-ba-ref', String(i));
    let txt = (el.innerText || el.value || el.getAttribute('placeholder') ||
               el.getAttribute('aria-label') || el.getAttribute('title') || '');
    txt = String(txt).replace(/\s+/g, ' ').trim().slice(0, 90);
    out.push({i: i, tag: el.tagName.toLowerCase(), type: el.getAttribute('type') || '',
              text: txt, name: el.getAttribute('name') || '',
              href: el.href ? String(el.href).slice(0, 110) : ''});
    i += 1;
    if (i >= 150) break;
  }
  const body = document.body ? document.body.innerText.replace(/\s+/g, ' ') : '';
  // lengths and checked flags only: enough to notice a change, never the values
  const vals = Array.from(document.querySelectorAll('input,textarea,select')).map(el =>
    (el.type === 'checkbox' || el.type === 'radio') ? (el.checked ? '1' : '0')
    : String(el.value == null ? '' : el.value).length).join(',');
  return {els: out, title: document.title, url: location.href, body: body.slice(0, 2600), vals: vals};
}"""

FRAME_MAX = 4
REF_RE = re.compile(r"^(?:f(\d+):)?(\d+)$")


def observe(page) -> dict:
    """Everything the model sees of one step: main page, its iframes and its tabs."""
    info = None
    for attempt in range(3):
        try:
            info = page.evaluate(OUTLINE_JS)
            break
        except Exception as e:
            msg = str(e)
            if attempt < 2 and ("Execution context was destroyed" in msg or "Cannot find context" in msg or "navigation" in msg.lower()):
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=3000)
                except Exception:
                    pass
                time.sleep(0.35)
                continue
            raise
    shot = page.screenshot(type="jpeg", quality=60, full_page=False)
    info["shot"] = shot
    info["frames"] = read_frames(page)
    info["tabs"] = read_tabs(page)
    return info


def read_frames(page) -> list:
    """The page's iframes that hold something, with refs prefixed f<index>:.

    An iframe is a separate document inside an element, so an element of it is
    not in the main frame's element list and a main-frame ref cannot reach it.
    Playwright can still evaluate and click inside the frame, which is what
    makes a lookup layer or an auth form usable.
    """
    out = []
    try:
        frames = list(page.frames)
    except Exception:
        return out
    for idx, fr in enumerate(frames):
        if idx == 0 or len(out) >= FRAME_MAX:
            continue
        try:
            info = fr.evaluate(OUTLINE_JS)
        except Exception:
            continue
        body = str(info.get("body") or "").strip()
        els = info.get("els") or []
        if not body and not els:
            continue
        out.append({"idx": idx, "url": str(info.get("url") or "")[:160],
                    "title": str(info.get("title") or "")[:80],
                    "body": body[:1200], "els": els[:50],
                    "vals": str(info.get("vals") or "")})
    return out


def read_tabs(page) -> list:
    out = []
    try:
        for i, p in enumerate(page.context.pages):
            closed = False
            try:
                closed = p.is_closed()
            except Exception:
                closed = True
            if closed:
                continue
            title = ""
            try:
                title = p.title()[:80]
            except Exception:
                pass
            out.append({"i": i, "title": title, "url": p.url[:200],
                        "active": p is page})
    except Exception:
        pass
    return out


def obs_sig(obs: dict) -> str:
    """A cheap fingerprint of what is on screen, to tell a real change from a dead click."""
    frames = obs.get("frames") or []
    return "|".join([str(obs.get("url") or ""), str(obs.get("title") or ""),
                     str(len(str(obs.get("body") or ""))),
                     str(len(obs.get("els") or [])), str(obs.get("vals") or ""),
                     str(sum(len(f.get("body") or "") for f in frames)),
                     str(sum(len(f.get("els") or []) for f in frames))])


def live_sig(page) -> str:
    """The same fingerprint read again after an action, without a screenshot."""
    try:
        info = page.evaluate(OUTLINE_JS)
    except Exception:
        return ""
    info["frames"] = read_frames(page)
    return obs_sig(info)


def el_line(ref, e) -> str:
    bits = ['[%s]' % ref, e["tag"]]
    if e.get("type"):
        bits.append("type=" + e["type"])
    if e.get("text"):
        bits.append('"%s"' % e["text"])
    if e.get("href"):
        bits.append(e["href"])
    return " ".join(bits)


def describe(obs: dict) -> str:
    lines = ["URL: " + str(obs.get("url", "")),
             "TITLE: " + str(obs.get("title", ""))[:160]]
    tabs = obs.get("tabs") or []
    if len(tabs) > 1:
        lines.append("TABS: " + " ".join(
            "[%d%s] %s — %s" % (t["i"], "*" if t.get("active") else "",
                                 t.get("title") or "(제목 없음)", t.get("url") or "")
            for t in tabs))
    lines += ["VISIBLE TEXT: " + str(obs.get("body", ""))[:2200],
              "INTERACTIVE ELEMENTS:"]
    for e in obs.get("els", [])[:120]:
        lines.append(el_line(e["i"], e))
    frames = obs.get("frames") or []
    if frames:
        lines.append("IFRAMES (read a whole frame with f<n>; click or type one element with f<n>:<i>):")
        for f in frames:
            lines.append("[iframe f%d] %s %s" % (f["idx"], f.get("title") or "", f.get("url") or ""))
            if f.get("body"):
                lines.append("    text: " + str(f["body"])[:900])
            for e in f.get("els", [])[:40]:
                lines.append("    " + el_line("f%d:%d" % (f["idx"], e["i"]), e))
    return "\n".join(lines)


def ref_target(page, ref):
    """(document, element number) for a ref like 12, f2:12 or f2.

    A ref without a prefix is a main-frame element; f<n>:<i> is element i of the
    document in the page's n-th frame, which is how a lookup layer, an address
    search or an auth form inside an iframe becomes reachable. A bare f<n> is
    the whole iframe (read its text), the short form the model reaches for when
    it wants a frame's content rather than one element.
    """
    text = str(ref).strip()
    only = re.match(r"^f(\d+)$", text)
    frames = list(page.frames)
    if only:
        idx = int(only.group(1))
        if idx <= 0 or idx >= len(frames):
            raise RuntimeError("iframe f%d is gone; read the page again" % idx)
        return frames[idx], None
    m = REF_RE.match(text)
    if not m:
        raise RuntimeError("bad ref %r (use 12, f2:12 or f2)" % (ref,))
    if m.group(1) is None:
        return page, int(m.group(2))
    idx = int(m.group(1))
    if idx <= 0 or idx >= len(frames):
        raise RuntimeError("iframe f%d is gone; read the page again" % idx)
    return frames[idx], int(m.group(2))


def tab_pages(page) -> list:
    out = []
    try:
        for p in page.context.pages:
            try:
                if not p.is_closed():
                    out.append(p)
            except Exception:
                continue
    except Exception:
        pass
    return out


# extract_text returns a page of text up to EXTRACT_TEXT_MAX characters and says
# where that chunk sits in the whole text, so a long page can be read in parts
# (offset) or searched in one step (search_text).  Until 2.6.2 every action
# result was cut to 300 characters in the task history, so the model never saw
# the text it asked for: on the 12,143-line pastelbook download listing it
# called extract_text twelve times with max_chars 5000 -> 100000 and still got
# the same first line.  For extract_text the whole chunk now goes into history.
EXTRACT_TEXT_MAX = int(os.environ.get("EXTRACT_TEXT_MAX", "8000") or "8000")
EXTRACT_HISTORY_MAX = EXTRACT_TEXT_MAX + 400


def extract_slice(txt: str, mx: int = 2500, off: int = 0, ref: str | None = None) -> str:
    """One extract_text chunk with where it sits in the whole page text."""
    total = len(str(txt or ""))
    txt = str(txt or "")
    try:
        mx = int(mx or 2500)
    except (TypeError, ValueError):
        mx = 2500
    mx = max(200, min(mx, EXTRACT_TEXT_MAX))
    try:
        off = max(0, int(off or 0))
    except (TypeError, ValueError):
        off = 0
    chunk = txt[off:off + mx] if off < total else ""
    out = "text: " + chunk
    if off >= total and total:
        return out + "\n… [offset %d is past the end: the text has %d chars]" % (off, total)
    if off > 0 or off + len(chunk) < total:
        end = off + len(chunk)
        note = "… [chars %d-%d of %d]" % (off + 1 if total else 0, end, total)
        if end < total:
            r = ("ref=%s, " % ref) if ref not in (None, "") else ""
            note += (" · more: extract_text(%soffset=%d) · to find a word anywhere: search_text(query)"
                     % (r, end))
        else:
            note += " · end of text"
        out += "\n" + note
    return out


def page_search_lines(page, query: str, limit: int = 30) -> str:
    """Search the text of the page and every iframe for a word or phrase."""
    q = str(query or "").strip()
    if not q:
        return "error: query is required"
    try:
        lim = int(limit or 30)
    except (TypeError, ValueError):
        lim = 30
    lim = max(1, min(lim, 60))
    texts = []
    try:
        texts.append(page.inner_text("body"))
    except Exception:
        pass
    try:
        for idx, fr in enumerate(list(page.frames)):
            if idx == 0:
                continue
            try:
                texts.append(fr.inner_text("body"))
            except Exception:
                continue
    except Exception:
        pass
    lines = []
    for txt in texts:
        lines += [ln.strip() for ln in str(txt or "").splitlines() if ln.strip()]
    if not lines:
        return "no text on this page"
    ql = q.lower()
    hits = [(i, ln) for i, ln in enumerate(lines) if ql in ln.lower()]
    if not hits:
        return "no line contains %r (searched %d lines of page text)" % (q, len(lines))
    out = ["%d matching line(s) for %r in %d lines:" % (len(hits), q, len(lines))]
    for i, ln in hits[:lim]:
        out.append("L%d: %s" % (i + 1, ln[:300]))
    if len(hits) > lim:
        out.append("… +%d more (raise limit to see more)" % (len(hits) - lim))
    return "\n".join(out)


def history_window(history: list, n: int = 14, max_chars: int = 30000) -> list:
    """The newest history lines that fit the prompt budget.

    An extract_text result carries up to EXTRACT_HISTORY_MAX characters, so the
    last 14 lines blindly could send over 100k characters of page text.  Keep
    the newest lines while they fit (the newest chunk is always kept).
    """
    out: list = []
    used = 0
    for h in reversed(list(history)[-n:]):
        if out and used + len(h) > max_chars:
            break
        out.append(h)
        used += len(h)
    out.reverse()
    return out


def act(page, name: str, args: dict, vault_user: str = "",
        secrets_used: list | None = None, session: dict | None = None) -> str:
    used = secrets_used if secrets_used is not None else []
    if name == "open_url":
        url = str(args.get("url", "")).strip()
        if not re.match(r"^https?://", url):
            return "error: only http(s) urls"
        # SSRF guard: the same private-address refusal applies on direct, tor
        # and vpn routes alike (checked before the request leaves the browser).
        check_public_url(url)
        if session is not None:
            session["nav"] = {"url": url, "status": 0, "block": "", "error": ""}
        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=45000)
            page.wait_for_timeout(1200)
        except Exception as e:
            if session is not None:
                session["nav"] = {"url": url, "status": 0, "block": "",
                                  "error": str(e)[:200]}
            raise
        status = int(getattr(resp, "status", 0) or 0) if resp is not None else 0
        block = ""
        if status in (403, 429, 451):
            block = "http_%d" % status
        if not block:
            block = page_block_reason(page, 0)
        if session is not None:
            session["nav"] = {"url": url, "status": status, "block": block,
                              "error": "", "title": _safe_title(page)}
        if block:
            return "opened %s · blocked: %s" % (url, block)
        return "opened " + url
    if name == "click":
        if args.get("ref") is not None:
            tgt, n = ref_target(page, args["ref"])
            if n is None:
                raise RuntimeError("f%s is a whole iframe: give an element like f%s:3"
                                   % (args["ref"], args["ref"]))
            tgt.locator('[data-ba-ref="%d"]' % n).first.click(timeout=15000)
            page.wait_for_timeout(600)
            return "clicked ref %s" % args["ref"]
        text = str(args.get("text", ""))
        try:
            page.get_by_text(text, exact=False).first.click(timeout=8000)
        except Exception:
            # the label may live inside an iframe
            done = False
            for fr in list(page.frames)[1:]:
                try:
                    fr.get_by_text(text, exact=False).first.click(timeout=4000)
                    done = True
                    break
                except Exception:
                    continue
            if not done:
                raise
        page.wait_for_timeout(800)
        return "clicked text %r" % text
    if name == "type_text":
        text = str(args.get("text", ""))
        # {{vault:id:field}} is resolved here, at the moment of typing, and the
        # value goes only into the page. Callers log the placeholder, never this.
        if "{{vault:" in text or "{{ vault:" in text:
            text, missing = vault_fill(text, vault_user, used)
            if missing:
                return "error: unknown vault placeholder " + missing[0]
        loc = None
        if args.get("ref") is not None:
            tgt, n = ref_target(page, args["ref"])
            if n is None:
                raise RuntimeError("f%s is a whole iframe: give an input like f%s:3"
                                   % (args["ref"], args["ref"]))
            loc = tgt.locator('[data-ba-ref="%d"]' % n).first
            loc.click(timeout=15000)
        if args.get("clear", True) is not False and loc is not None:
            try:
                loc.fill("")
            except Exception:
                pass
        page.keyboard.type(text, delay=15)
        if args.get("submit"):
            page.keyboard.press("Enter")
            page.wait_for_timeout(1500)
        return "typed %d chars into ref %s" % (len(text), args.get("ref"))
    if name == "press_key":
        page.keyboard.press(str(args.get("key", "Enter")))
        page.wait_for_timeout(1000)
        return "pressed " + str(args.get("key"))
    if name == "scroll":
        n = int(args.get("times", 1) or 1)
        for _ in range(max(1, min(n, 6))):
            page.mouse.wheel(0, 700 if args.get("direction", "down") == "down" else -700)
            page.wait_for_timeout(350)
        return "scrolled %s x%d" % (args.get("direction", "down"), n)
    if name == "extract_text":
        try:
            mx = int(args.get("max_chars", 2500) or 2500)
        except (TypeError, ValueError):
            mx = 2500
        try:
            off = max(0, int(args.get("offset") or 0))
        except (TypeError, ValueError):
            off = 0
        if args.get("ref") is not None:
            tgt, n = ref_target(page, args["ref"])
            if n is None:
                inner = tgt.locator("body").first
                txt = inner.inner_text(timeout=10000)
            else:
                txt = tgt.locator('[data-ba-ref="%d"]' % n).first.inner_text(timeout=10000)
        else:
            txt = page.inner_text("body")
            extra = []
            for idx, fr in enumerate(list(page.frames)):
                if idx == 0:
                    continue
                try:
                    body = fr.inner_text("body")
                except Exception:
                    continue
                if body.strip():
                    extra.append("[iframe f%d] %s" % (idx, body.strip()[:1200]))
            if extra:
                txt = txt + "\n\n" + "\n\n".join(extra)
        return extract_slice(txt, mx, off, args.get("ref"))
    if name == "search_text":
        return page_search_lines(page, args.get("query"), args.get("limit", 30))
    if name == "list_tabs":
        pages = tab_pages(page)
        if not pages:
            return "tabs: none"
        return "tabs: " + " | ".join(
            "[%d%s] %s %s" % (i, "*" if p is page else "", _safe_title(p), p.url[:120])
            for i, p in enumerate(pages))
    if name == "switch_tab":
        pages = tab_pages(page)
        try:
            idx = int(args.get("index", 0))
        except (TypeError, ValueError):
            return "error: index must be a number"
        if idx < 0 or idx >= len(pages):
            return "error: no tab %d (there are %d)" % (idx, len(pages))
        if session is None:
            return "error: no session to switch"
        session["page"] = pages[idx]
        session["known_pages"] = pages
        return "switched to tab %d: %s" % (idx, pages[idx].url[:160])
    if name == "wait":
        sec = min(float(args.get("seconds", 2) or 2), 10)
        page.wait_for_timeout(int(sec * 1000))
        return "waited %.1fs" % sec
    if name == "finish":
        return "finish"
    return "error: unknown tool " + name


def _safe_title(p) -> str:
    try:
        return p.title()[:80]
    except Exception:
        return ""


# ---------------------------------------------------------------- session pool
class SessionPool:
    """One browser per process, one persistent BrowserContext per session_id.

    Everything here runs on the single worker thread, which is also the thread
    that created the Playwright objects; that keeps the sync API safe.
    """

    def __init__(self) -> None:
        self.pw = None
        self.browser = None
        self.sessions: dict[str, dict] = {}

    def _ensure_browser(self):
        if self.browser is not None:
            try:
                if self.browser.is_connected():
                    return self.browser
            except Exception:
                pass
            self._drop_browser()
        from playwright.sync_api import sync_playwright
        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                  "--lang=ko-KR", "--window-size=1180,820"])
        return self.browser

    def _drop_browser(self) -> None:
        for sid in list(self.sessions):
            self._close(sid)
        try:
            if self.browser:
                self.browser.close()
        except Exception:
            pass
        try:
            if self.pw:
                self.pw.stop()
        except Exception:
            pass
        self.browser = None
        self.pw = None

    def _new_context(self, sid: str, route: str = "direct",
                     proxy: str | None = None) -> dict:
        b = self._ensure_browser()
        route = route if route in ("direct", "tor", "vpn") else "direct"
        proxy_cfg = route_proxy_settings(route, proxy)
        kw: dict = dict(
            viewport={"width": 1180, "height": 820}, user_agent=UA,
            locale="ko-KR", timezone_id="Asia/Seoul", device_scale_factor=1)
        if proxy_cfg:
            kw["proxy"] = proxy_cfg
        ctx = b.new_context(**kw)
        try:
            # every request of this context (including redirects, subresources
            # and popups) passes the SSRF guard regardless of the route
            ctx.route("**/*", _playwright_guard)
        except Exception:
            pass
        page = ctx.new_page()
        page.set_default_timeout(20000)
        now = time.time()
        s = {"ctx": ctx, "page": page, "created": now, "last": now, "tasks": 0,
             "close_req": False, "known_pages": [page], "route": route,
             "proxy": (proxy or "") if route == "vpn" else ""}
        self.sessions[sid] = s
        return s

    def set_route(self, sid: str, route: str, proxy: str | None = None) -> dict:
        """Rebuild a session's BrowserContext on another route.

        A fresh context gives the bypass route its own cookie jar, storage,
        proxy and browser fingerprint: nothing from the direct session comes
        across.  Called only on the worker thread (same thread as Playwright).
        """
        route = route if route in ("direct", "tor", "vpn") else "direct"
        self._close(sid)
        return self._new_context(sid, route=route, proxy=proxy)

    def get(self, sid: str) -> dict:
        s = self.sessions.get(sid)
        if s is not None:
            try:
                if s["page"].is_closed():
                    raise RuntimeError("page closed")
            except Exception:
                self._close(sid)
                s = None
        if s is None:
            s = self._new_context(sid)
            while len(self.sessions) > MAX_CONTEXTS:
                oldest = min(self.sessions, key=lambda k: self.sessions[k]["last"])
                if oldest == sid:
                    break
                self._close(oldest)
        s["last"] = time.time()
        s["tasks"] += 1
        return s

    def _close(self, sid: str) -> None:
        s = self.sessions.pop(sid, None)
        if not s:
            return
        try:
            s["ctx"].close()
        except Exception:
            pass

    # -- tabs and popups ---------------------------------------------------
    # The site opens a popup (a phone auth, a postcode lookup, a payment sheet)
    # as a new Page in the same context. The model only ever sees one page, so
    # a popup that nobody adopts is invisible and the task loops on the button
    # that opened it. sync_page adopts the newest page after an action and falls
    # back when the popup closes itself, and reports either as a step note.
    def sync_page(self, sid: str) -> tuple[str, dict | None]:
        s = self.sessions.get(sid)
        if not s:
            return "", None
        try:
            pages = [p for p in s["ctx"].pages if not p.is_closed()]
        except Exception:
            pages = []
        cur = s.get("page")
        cur_closed = True
        if cur is not None:
            try:
                cur_closed = cur.is_closed()
            except Exception:
                cur_closed = True
        if cur_closed:
            try:
                s["page"] = pages[-1] if pages else s["ctx"].new_page()
            except Exception:
                return "", s
            note = "이전 탭이 닫혀 다른 탭으로 이어갑니다: " + str(s["page"].url)[:160]
            return note, s["page"]
        # Only a page that was not open before this action is a popup the model
        # has not seen. Adopting "the newest page" on every step would undo an
        # explicit switch_tab back to the page the popup was opened from.
        known = s.setdefault("known_pages", [])
        fresh = [p for p in pages if p not in known]
        s["known_pages"] = pages
        if fresh:
            newest = fresh[-1]
            try:
                newest.wait_for_load_state("domcontentloaded", timeout=4000)
            except Exception:
                pass
            s["page"] = newest
            return ("새 탭/팝업이 열려 그 탭으로 전환했습니다: %s — %s"
                    % (_safe_title(newest), str(newest.url)[:160])), newest
        return "", cur

    # -- closing on request ---------------------------------------------
    # Playwright's sync API may only be touched from the thread that made it,
    # so an HTTP handler never closes a context itself: it flags the session and
    # the worker (which is idle between tasks, or between steps of a task) does
    # the close. A close asked for while the task of THAT session is running is
    # applied right after that task, because closing the page under it would
    # turn a user's running task into a crash.
    def request_close(self, sid: str) -> bool:
        s = self.sessions.get(sid)
        if not s:
            return False
        s["close_req"] = True
        return True

    def apply_pending(self, keep_sid: str | None = None) -> list:
        closed = []
        for sid, s in list(self.sessions.items()):
            if s.get("close_req") and sid != keep_sid:
                self._close(sid)
                closed.append(sid)
        return closed

    def flag_idle(self, idle_sec: int, keep_sid: str | None = None) -> list:
        cutoff = time.time() - max(0, int(idle_sec))
        flagged = []
        for sid, s in list(self.sessions.items()):
            if sid == keep_sid:
                continue
            if s["last"] < cutoff:
                s["close_req"] = True
                flagged.append(sid)
        return flagged

    def sweep(self) -> list:
        """Close contexts idle longer than SESSION_IDLE_SEC; returns closed ids."""
        cutoff = time.time() - SESSION_IDLE_SEC
        closed = []
        for sid, s in list(self.sessions.items()):
            if s["last"] < cutoff:
                self._close(sid)
                closed.append(sid)
        return closed

    def info(self) -> list:
        now = time.time()
        rows = []
        for sid, s in list(self.sessions.items()):
            try:
                live_url = s["page"].url if not s["page"].is_closed() else ""
            except Exception:
                live_url = ""
            rows.append({"session_id": sid,
                         "contexts": 1,
                         "context_open": True,
                         "route": s.get("route") or "direct",
                         "tasks": s["tasks"],
                         "idle_sec": int(now - s["last"]),
                         "last_used_at": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                                       time.localtime(s["last"])),
                         "close_pending": bool(s.get("close_req")),
                         "live_url": live_url})
        return rows


POOL = SessionPool()


# ---------------------------------------------------------------- vault
# One person's items live in one file, and every field value is sealed with
# AES-256-GCM before it is written. The key never leaves the server: an
# environment variable when provided, otherwise a 0600 file generated on first
# use. There is deliberately no endpoint that returns a value: the only place a
# value is decrypted is the browser input step that types {{vault:id:field}}.
VAULT_PERSON_RE = re.compile(r"[^A-Za-z0-9_-]")
VAULT_TAG = re.compile(r"\{\{\s*vault:([A-Za-z0-9_-]{1,40}):([A-Za-z0-9_-]{1,40})\s*\}\}")
VAULT_KINDS = ("login", "card", "note")
VAULT_LOCK = threading.Lock()
_VAULT_KEY: dict = {"key": None}


def _decode_key(raw: str) -> bytes:
    raw = raw.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        return bytes.fromhex(raw)
    try:
        b = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if len(b) == 32:
            return b
    except Exception:
        pass
    return hashlib.sha256(raw.encode("utf-8")).digest()


def vault_key() -> bytes:
    if _VAULT_KEY["key"]:
        return _VAULT_KEY["key"]
    env = (os.environ.get("VAULT_MASTER_KEY") or "").strip()
    if env:
        key = _decode_key(env)
    else:
        path = DATA / ".vault_master.key"
        if path.exists():
            key = path.read_bytes()[:32]
            if len(key) != 32:
                raise RuntimeError("vault key file is damaged")
        else:
            key = secrets.token_bytes(32)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
    _VAULT_KEY["key"] = key
    return key


def vault_user_key(x_vault_user: str = "", x_user_key: str = "",
                   session_id: str = "") -> str:
    """The person whose vault this request touches.

    The mini-app backend sets this header from the app's X-User hash, which the
    page cannot choose. A caller that talks to the agent directly gets a key
    derived from its own session id, so two direct callers never share a vault.
    """
    for raw in (x_vault_user, x_user_key):
        k = VAULT_PERSON_RE.sub("", (raw or "").strip())[:40]
        if k:
            return k
    sid = clean_sid(session_id or "")
    return "s" + hashlib.sha256(sid.encode("utf-8")).hexdigest()[:12] if sid else "anon"


def vault_path(user_key: str) -> Path:
    safe = VAULT_PERSON_RE.sub("", user_key)[:40] or "anon"
    return VAULT_DIR / (safe + ".enc")


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def vault_seal(user_key: str, item_id: str, field: str, value: str) -> str:
    if not HAVE_AES:
        raise RuntimeError("cryptography is not installed")
    aad = (user_key + "|" + item_id + "|" + field).encode("utf-8")
    nonce = secrets.token_bytes(12)
    ct = AESGCM(vault_key()).encrypt(nonce, value.encode("utf-8"), aad)
    return "v1." + _b64e(nonce) + "." + _b64e(ct)


def vault_open(user_key: str, item_id: str, field: str, sealed: str) -> str | None:
    try:
        ver, nonce, ct = (sealed or "").split(".", 2)
        if ver != "v1":
            return None
        aad = (user_key + "|" + item_id + "|" + field).encode("utf-8")
        return AESGCM(vault_key()).decrypt(_b64d(nonce), _b64d(ct), aad).decode("utf-8")
    except Exception:
        return None


def vault_load(user_key: str) -> dict:
    path = vault_path(user_key)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        doc = {}
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        doc = {"version": 1, "user_key": user_key, "items": []}
    doc.setdefault("version", 1)
    doc["user_key"] = user_key
    return doc


def vault_save(user_key: str, doc: dict) -> None:
    path = vault_path(user_key)
    tmp = path.with_suffix(".enc.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def mask_value(value: str) -> str:
    """A preview that identifies nothing: only the last 4 characters show."""
    s = str(value or "")
    if not s:
        return ""
    if len(s) <= 4:
        return "•" * len(s)
    return "•" * min(len(s) - 4, 12) + s[-4:]


def vault_item_public(item: dict, user_key: str) -> dict:
    return {
        "id": item.get("id", ""),
        "label": item.get("label", ""),
        "site": item.get("site", ""),
        "kind": item.get("kind", "login"),
        "fields": [{"key": f.get("key", ""),
                    "preview": mask_value(vault_open(user_key,
                                                     item.get("id", ""),
                                                     f.get("key", ""),
                                                     f.get("enc", "")) or "")}
                   for f in item.get("fields", []) if isinstance(f, dict)],
        "updated_at": item.get("updated_at", ""),
    }


def vault_list(user_key: str) -> list:
    doc = vault_load(user_key)
    out = []
    for item in doc.get("items", []):
        if isinstance(item, dict):
            out.append(vault_item_public(item, user_key))
    return out


def vault_field_value(user_key: str, item_id: str, field: str) -> str | None:
    doc = vault_load(user_key)
    for item in doc.get("items", []):
        if not isinstance(item, dict) or item.get("id") != item_id:
            continue
        for f in item.get("fields", []):
            if isinstance(f, dict) and f.get("key") == field:
                return vault_open(user_key, item_id, field, f.get("enc", ""))
    return None


def vault_index(user_key: str) -> list:
    """Placeholders and their labels only — what the model is allowed to see."""
    rows = []
    for item in vault_list(user_key):
        for f in item.get("fields", []):
            rows.append({"tag": "{{vault:%s:%s}}" % (item["id"], f["key"]),
                         "label": item["label"], "site": item["site"],
                         "kind": item["kind"], "field": f["key"]})
    return rows


def vault_fill(text: str, user_key: str, used: list) -> tuple[str, list]:
    """Replace {{vault:id:field}} with its value, at input time only."""
    missing: list = []

    def repl(m):
        val = vault_field_value(user_key, m.group(1), m.group(2))
        if val is None:
            missing.append(m.group(0))
            return m.group(0)
        used.append(val)
        return val

    return VAULT_TAG.sub(repl, text), missing


def scrub(text: Any, used: list) -> str:
    """Remove any decrypted value from a line that is about to be stored."""
    s = str(text if text is not None else "")
    for v in used:
        if v and len(v) >= 3:
            s = s.replace(v, "•••")
    return s


def vault_prompt_block(user_key: str) -> str:
    rows = vault_index(user_key)
    if not rows:
        return ""
    lines = ["\n\n=== VAULT (this person's saved secrets) ===",
             "You may put these tags where a value should be typed. The server replaces the tag",
             "with the real value only at the moment it types into the page; you never see it.",
             "Use the tag exactly as written, in the `text` argument of type_text.",
             "Never ask the user for these values and never print a value yourself."]
    for r in rows:
        lines.append("- %s → %s %s (%s%s)" % (r["tag"], r["label"], r["field"],
                                              r["kind"], (", " + r["site"]) if r["site"] else ""))
    return "\n".join(lines)


# ---------------------------------------------------------------- watches
# A watch is a recurring browser task: open a page, look at one thing, keep the
# summary. One background loop enqueues what is due on the same single worker,
# so a watch never runs beside a person's task.
WATCH_LOCK = threading.Lock()
WATCHES: dict[str, dict] = {}
WATCH_MIN_INTERVAL = 5


def load_watches() -> None:
    try:
        raw = json.loads(WATCHES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return
    items = raw.get("watches") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return
    for w in items:
        if isinstance(w, dict) and w.get("id"):
            w.setdefault("enabled", True)
            w.setdefault("interval_min", 60)
            w.setdefault("changed", False)
            WATCHES[str(w["id"])] = w


def save_watches() -> None:
    tmp = WATCHES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"version": 1,
                               "watches": list(WATCHES.values())},
                              ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(WATCHES_FILE)


def watch_public(w: dict) -> dict:
    return {k: w.get(k) for k in ("id", "name", "url", "goal", "interval_min",
                                  "enabled", "created_at", "last_run_at", "last_status",
                                  "last_summary", "last_changed_at", "changed",
                                  "last_task_id", "last_error", "running", "route")}


def watch_own(w: dict, owner_key: str) -> bool:
    return bool(owner_key) and w.get("user_key") == owner_key


def watch_task_goal(w: dict) -> str:
    url = str(w.get("url") or "").strip()
    goal = str(w.get("goal") or "").strip()
    base = ("%s 페이지를 열고 다음을 확인해서 지금 값을 한두 문장으로 간결하게 요약해줘: %s"
            % (url, goal)) if url else goal
    return base[:1800]


def watch_enqueue(w: dict, force: bool = False) -> str | None:
    """Queue one run of this watch on the shared worker; return the task id."""
    if not w.get("enabled") and not force:
        return None
    tid = uuid.uuid4().hex[:10]
    sid = clean_sid(w.get("session_id") or ("watch-" + w["id"]))
    raw_goal = watch_task_goal(w)[:2000]
    shown_goal, goal_secrets = mask_goal(raw_goal)
    t = {"id": tid, "goal": shown_goal, "status": "queued", "steps": [],
         "result": "", "error": "", "session_id": sid,
         "actor_label": "감시 · " + str(w.get("name") or "")[:30],
         "role": "watch", "skill": "page-monitor",
         "flags": risk_flags(raw_goal),
         "route": w.get("route") or DEFAULT_ROUTE,
         "watch_id": w["id"], "vault_user": w.get("user_key", ""),
         "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    RAW_GOALS[tid] = raw_goal
    RAW_SECRETS[tid] = goal_secrets
    TASKS[tid] = t
    (DATA / "tasks" / tid).mkdir(parents=True, exist_ok=True)
    save(t)
    QUEUE.put(tid)
    w["last_task_id"] = tid
    w["last_run_ts"] = time.time()
    w["last_run_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    w["running"] = True
    return tid


def watch_finish(t: dict) -> None:
    """Fold a finished watch task's summary into its watch record."""
    wid = t.get("watch_id")
    if not wid:
        return
    with WATCH_LOCK:
        w = WATCHES.get(wid)
        if not w:
            return
        w["running"] = False
        w["last_status"] = t.get("status", "")
        if t.get("status") == "done" and t.get("result"):
            new = re.sub(r"\s+", " ", str(t["result"])).strip()[:800]
            old = re.sub(r"\s+", " ", str(w.get("last_summary") or "")).strip()
            w["changed"] = bool(old) and new != old
            if w["changed"]:
                w["last_changed_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            w["last_summary"] = new
            w["last_error"] = ""
        elif t.get("status") != "done":
            w["last_error"] = str(t.get("error") or t.get("result") or "")[:300]
        save_watches()


def watch_loop() -> None:
    while True:
        time.sleep(15)
        try:
            now = time.time()
            due = []
            with WATCH_LOCK:
                for w in WATCHES.values():
                    if not w.get("enabled") or w.get("running"):
                        continue
                    interval = max(WATCH_MIN_INTERVAL, int(w.get("interval_min") or 60))
                    last = float(w.get("last_run_ts") or 0)
                    if now - last >= interval * 60:
                        due.append(w)
            for w in due:
                tid = watch_enqueue(w)
                if tid:
                    save_watches()
                else:
                    w["running"] = False
        except Exception:
            continue


# ---------------------------------------------------------------- task runner
def last_step_note(t: dict) -> str:
    """One line naming the last thing the task did, for a failure reason.

    A failed task used to keep an empty `error` when the model called
    finish(success=false) or the step budget ran out, so the mini-app showed a
    failure with no reason. Every failure now ends with this note.
    """
    steps = t.get("steps") or []
    if not steps:
        return "실행한 동작 없음"
    s = steps[-1]
    act = str(s.get("action") or "동작")
    det = str(s.get("detail") or "").replace("\n", " ").strip()[:100]
    obs = str(s.get("obs") or "").replace("\n", " ").strip()[:140]
    bits = ["%s단계 %s" % (s.get("n") or len(steps), act)]
    if det and det != act:
        bits.append("입력 " + det)
    if obs and obs not in det:
        bits.append("결과 " + obs)
    return (" · ".join(bits))[:260]


def _url_base(u: str) -> str:
    return str(u or "").split("#", 1)[0].strip().rstrip("/")


def content_text(c: Any) -> str:
    """Plain text of a model reply's `content`, including list-of-parts payloads.

    Some OpenAI-compatible upstreams return a list of content parts
    (`[{"type": "text", "text": "..."}]`) instead of a plain string.
    """
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, dict):
        for k in ("text", "content", "value"):
            v = c.get(k)
            if isinstance(v, str):
                return v
        return ""
    if isinstance(c, (list, tuple)):
        parts = [content_text(it) for it in c]
        return "\n".join(p for p in parts if p)
    return str(c)


def run_task(tid: str) -> None:
    t = TASKS[tid]
    sid = t.get("session_id", "legacy")
    BUSY["id"] = tid
    BUSY["session"] = sid
    BUSY["started"] = time.time()
    t["status"] = "running"
    t["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    save(t)

    skill = load_skills().get(t.get("skill") or "") if t.get("skill") else None
    allowed = set(skill["tools"]) if (skill and skill.get("tools")) else None
    vault_user = str(t.get("vault_user") or "")
    vault_block = vault_prompt_block(vault_user) if vault_user else ""
    # Values found in the goal (password, phone, name, ...) are scrubbed from
    # every step line and result exactly like a decrypted vault value, so a
    # model that types them into a form does not leak them into the audit log.
    secrets_used: list = list(RAW_SECRETS.get(tid) or [])

    requested_route = (normalize_route(t.get("route"), "")
                       or normalize_route((skill or {}).get("route"), "")
                       or DEFAULT_ROUTE)
    task_route = requested_route if requested_route in ROUTE_CHOICES else "auto"
    task_proxy = str(t.get("proxy") or "").strip()
    route_used = "direct"
    bypass_attempts = 0
    bypass_tried: set[str] = set()
    t["route_requested"] = task_route
    t["route_events"] = list(t.get("route_events") or [])

    history: list[str] = []
    budget = int(t.get("max_steps") or MAX_STEPS)
    try:
        s = POOL.get(sid)
        if not isinstance(s, dict):
            s = {"page": None, "ctx": None}
        if task_route in ("direct", "tor", "vpn") and hasattr(POOL, "set_route"):
            cur = str(s.get("route") or "direct")
            want_proxy = task_proxy if task_route == "vpn" else ""
            if cur != task_route or (task_route == "vpn" and want_proxy
                                     and s.get("proxy") != want_proxy):
                if task_route == "tor" and bool(t.get("tor_newnym")):
                    try:
                        tor_newnym()
                        time.sleep(1.0)
                    except Exception:
                        pass
                ns = POOL.set_route(
                    sid, task_route,
                    proxy=(want_proxy or (VPN_PROXY if task_route == "vpn" else None)))
                if ns:
                    s = ns
        if task_route == "auto" and str(s.get("route") or "direct") != "direct" and hasattr(POOL, "set_route"):
            ns = POOL.set_route(sid, "direct")
            if ns:
                s = ns
        if (task_route == "auto" and bool(t.get("tor_newnym"))
                and str(s.get("route") or "") == "tor"):
            try:
                tor_newnym()
                time.sleep(1.0)
            except Exception:
                pass
        if not s.get("route"):
            s["route"] = "direct" if task_route == "auto" else task_route
        route_used = str(s.get("route") or "direct")
        t["route_used"] = route_used
        page = s["page"]

        def _vpn_available() -> bool:
            return bool(task_proxy) or vpn_ready()

        def _pick_bypass(current: str) -> str:
            if bypass_attempts >= MAX_BYPASS:
                return ""
            if current == "direct":
                if tor_ready() and "tor" not in bypass_tried:
                    return "tor"
                if _vpn_available() and "vpn" not in bypass_tried:
                    return "vpn"
                return ""
            if current == "tor":
                if "tor-newnym" not in bypass_tried and tor_control_ready():
                    return "tor-newnym"
                if _vpn_available() and "vpn" not in bypass_tried:
                    return "vpn"
                return ""
            if current == "vpn":
                if tor_ready() and "tor" not in bypass_tried:
                    return "tor"
                return ""
            return ""

        def _switch_bypass(target: str, reason: str, step_no: int) -> bool:
            nonlocal s, page, route_used, bypass_attempts
            if not hasattr(POOL, "set_route"):
                return False
            from_r = route_used
            tgt = target
            if target == "tor-newnym":
                try:
                    ok_nn = bool(tor_newnym())
                except Exception:
                    ok_nn = False
                t["route_events"].append({"step": step_no, "event": "tor_newnym",
                                          "route": "tor", "ok": ok_nn, "reason": reason})
                try:
                    if ok_nn:
                        time.sleep(1.2)
                except Exception:
                    pass
                tgt = "tor"
                bypass_tried.add("tor-newnym")
            else:
                bypass_tried.add(tgt)
            proxy = (task_proxy or VPN_PROXY) if tgt == "vpn" else None
            try:
                ns = POOL.set_route(sid, tgt, proxy=proxy)
            except Exception as e:
                t["route_events"].append({"step": step_no, "event": "switch_failed",
                                          "route": tgt, "reason": reason,
                                          "error": str(e)[:120]})
                return False
            if not ns:
                return False
            s = ns
            page = s.get("page") or page
            s["route"] = tgt
            route_used = tgt
            bypass_attempts += 1
            t["route_events"].append({"step": step_no, "event": "switched",
                                      "from": from_r, "route": tgt, "reason": reason})
            t["route_used"] = tgt
            return True

        errors = 0
        last_sig = ""
        last_err = ""
        repeats = 0
        stuck: dict[str, int] = {}     # action -> times it changed nothing or failed
        dead_keys: set[tuple[str, str]] = set()  # (url_base, action key) permanently dead on that page
        click_sigs: dict[tuple[str, str], set[str]] = {}  # (url_base, click key) -> seen screen sigs
        same_click_id: tuple[str, str, str] | None = None
        same_click_streak = 0
        SAME_CLICK_LIMIT = 3
        opened_urls: dict[str, int] = {}  # normalized url -> times opened in this task
        last_note_norm = ""
        note_repeat_count = 0
        blocked = 0
        for step in range(1, budget + 1):
            if t.get("stop"):
                t["status"] = "stopped"
                t["result"] = "사용자 요청으로 중지되었습니다."
                break
            # a close asked for by the master on ANOTHER session takes effect here
            POOL.apply_pending(keep_sid=sid)
            page = s.get("page") or page
            try:
                if page is None or page.is_closed():
                    _note, _newp = POOL.sync_page(sid)
                    if _newp is not None:
                        page = _newp
            except Exception:
                pass
            obs = observe(page)
            t["shot"] = obs["shot"]
            (DATA / "tasks" / tid / "latest.jpg").write_bytes(obs["shot"])
            before = obs_sig(obs)

            content = [{"type": "text", "text": "STEP %d/%d\n%s" % (step, budget, describe(obs))},
                       {"type": "image_url", "image_url": {
                           "url": "data:image/jpeg;base64," + base64.b64encode(obs["shot"]).decode()}}]
            messages = [{"role": "system", "content": system_prompt(model_goal(tid, t), skill, vault_block)}]
            for h in history_window(history):
                messages.append({"role": "user", "content": h})
            messages.append({"role": "user", "content": content})

            if allowed is not None:
                allow_names = set(allowed) | {"finish", "list_tabs", "switch_tab"}
                allowed_tools = [
                    tl for tl in TOOLS
                    if (tl.get("function") or {}).get("name") in allow_names
                ]
                data = llm(messages, tools=allowed_tools)
            else:
                data = llm(messages)
            msg = (data.get("choices") or [{}])[0].get("message") or {}
            calls = msg.get("tool_calls") or []
            if not calls:
                say = scrub(content_text(msg.get("content")).strip(), secrets_used)
                entry = {"n": step, "action": "note", "detail": say[:400],
                         "url": obs.get("url", ""), "title": obs.get("title", ""),
                         "ok": True, "t": time.strftime("%H:%M:%S")}
                t["steps"].append(entry)
                say_norm = re.sub(r"\s+", " ", say).strip()[:160]
                if say_norm and say_norm == last_note_norm:
                    note_repeat_count += 1
                else:
                    last_note_norm = say_norm
                    note_repeat_count = 0
                history.append("You said (no tool): " + say[:300])
                history.append(
                    "WARNING: plain text without a tool call does NOT end the task. "
                    "Call the finish(success=true, summary=...) tool now to deliver your answer, "
                    "or call a browser tool for the next step."
                )
                if note_repeat_count >= 2 and len(say) >= 40:
                    t["status"] = "done"
                    t["result"] = say
                    t["auto_finished"] = "repeated_no_tool"
                    try:
                        t["a2ui"] = a2ui_mod.scrub_tree(
                            a2ui_mod.build(t["result"], obs.get("url", ""), obs.get("title", ""),
                                           None, surface="task-" + tid),
                            lambda s: scrub(s, secrets_used))
                    except Exception:
                        t["a2ui"] = []
                    save(t)
                    break
                save(t)
                continue

            call = calls[0]
            fn = (call.get("function") or {})
            name = fn.get("name") or ""
            raw_args = fn.get("arguments")
            if isinstance(raw_args, dict):
                args = raw_args
            else:
                try:
                    args = json.loads(raw_args or "{}")
                    if not isinstance(args, dict):
                        args = {}
                except Exception:
                    args = {}
            summary = scrub(str(args.get("summary", "")), secrets_used) if name == "finish" else ""
            entry = {"n": step, "action": name,
                     "detail": scrub(summary or json.dumps(args, ensure_ascii=False), secrets_used)[:500],
                     "url": obs.get("url", ""), "title": obs.get("title", ""),
                     "ok": True, "t": time.strftime("%H:%M:%S")}
            key = name + " " + json.dumps(args, ensure_ascii=False, sort_keys=True)
            cur_base = _url_base(obs.get("url", ""))
            try:
                if allowed is not None and name not in allowed and \
                        name not in ("finish", "list_tabs", "switch_tab"):
                    raise RuntimeError("tool %s is not enabled for skill %s" % (name, t.get("skill")))
                retryable = ("click", "type_text", "press_key", "extract_text")
                norm_open_url = (
                    str(args.get("url") or "").strip().rstrip("/")
                    if name == "open_url" else ""
                )
                cur_click_id = (cur_base, str(obs.get("title") or ""), key) if name == "click" else None
                if name == "click" and cur_click_id == same_click_id and same_click_streak >= SAME_CLICK_LIMIT:
                    dead_keys.add((cur_base, key))
                    blocked += 1
                    entry["action"] = "click (blocked)"
                    entry["ok"] = False
                    result = ("blocked: you clicked the exact same element %d times in a row on this page "
                              "without moving forward. Do not repeat it: try another element, search_text, "
                              "type_text, open the URL directly, or call finish with what you have. args=%s"
                              % (same_click_streak, json.dumps(args, ensure_ascii=False)[:120]))
                    entry["obs"] = result[:300]
                    errors = 0
                elif name == "open_url" and norm_open_url and opened_urls.get(norm_open_url, 0) >= 2:
                    blocked += 1
                    entry["action"] = "open_url (blocked)"
                    entry["ok"] = False
                    result = ("blocked: you already opened this URL twice in this task (%s). "
                              "Do not bounce between the same URLs: use click, scroll, extract_text, "
                              "or call finish with what you have." % norm_open_url[:120])
                    entry["obs"] = result[:300]
                    errors = 0
                elif name in retryable and ((cur_base, key) in dead_keys or stuck.get(key, 0) >= 2):
                    # An action that changed nothing twice will not change
                    # anything on the third try; keep it dead on this URL even if
                    # another click partially changes the screen.
                    dead_keys.add((cur_base, key))
                    blocked += 1
                    entry["action"] = name + " (blocked)"
                    entry["ok"] = False
                    result = ("blocked: the same %s was already done twice and it changed nothing or kept failing. "
                              "Do not repeat it: click another element, press Enter/Tab, open the address "
                              "directly, use an element inside an iframe (f<frame>:<n>), or call finish with "
                              "what you have. args=%s" % (name, json.dumps(args, ensure_ascii=False)[:120]))
                    entry["obs"] = result[:300]
                    errors = 0
                else:
                    route_before = route_used
                    if (name == "open_url" and task_route == "auto" and route_used == "tor"
                            and bool(args.get("tor_newnym"))):
                        if _switch_bypass("tor-newnym", "requested tor_newnym", step):
                            route_before = route_used
                    result = ""
                    last_exc: Exception | None = None
                    attempts = (MAX_BYPASS + 1) if task_route == "auto" else 1
                    for _try in range(attempts):
                        try:
                            result = act(page, name, args, vault_user=vault_user,
                                         secrets_used=secrets_used, session=s)
                            last_exc = None
                        except Exception as _e:
                            last_exc = _e
                            result = ""
                        reason = ""
                        if last_exc is not None:
                            reason = block_from_error(last_exc) if name == "open_url" else ""
                            if not reason:
                                raise last_exc
                        elif name == "open_url":
                            nav = s.get("nav") if isinstance(s, dict) else None
                            reason = str((nav or {}).get("block") or "")
                        elif (task_route == "auto" and route_used == "direct"
                              and isinstance(s, dict) and "route" in s
                              and hasattr(POOL, "set_route")):
                            try:
                                reason = page_block_reason(page)
                            except Exception:
                                reason = ""
                        if not reason or task_route != "auto":
                            break
                        target = _pick_bypass(route_used)
                        if not target:
                            if last_exc is not None:
                                raise last_exc
                            break
                        if not _switch_bypass(target, reason, step):
                            if last_exc is not None:
                                raise last_exc
                            break
                        result = (result or "") + " · bypass %s (%s)" % (route_used, reason)
                        if name != "open_url":
                            result = result + " — open the URL again on this route"
                            break
                    if last_exc is not None:
                        raise last_exc
                    if route_used != route_before and name == "open_url":
                        result = (result or "") + " · route=" + route_used
                    if name == "open_url" and norm_open_url:
                        opened_urls[norm_open_url] = opened_urls.get(norm_open_url, 0) + 1
                    result = scrub(result, secrets_used)
                    errors = 0
                    # a popup/tab this action opened, or the page it closed
                    note, newp = POOL.sync_page(sid)
                    if newp is not None:
                        page = newp
                    if note:
                        result = result + " · " + note
                    after_sig = live_sig(page)
                    changed = bool(note) or after_sig != before
                    oscillated = False
                    if name == "click" and not note and before and after_sig:
                        seen_s = click_sigs.setdefault((cur_base, key), set())
                        if after_sig in seen_s:
                            changed = False
                            oscillated = after_sig != before
                        seen_s.add(before)
                        seen_s.add(after_sig)
                    if not changed and name in ("click", "type_text", "press_key"):
                        stuck[key] = stuck.get(key, 0) + 1
                        if stuck[key] >= 2:
                            dead_keys.add((cur_base, key))
                        result = result + (" · back to previous screen state" if oscillated
                                           else " · no visible change on screen")
                    elif changed:
                        stuck.clear()
                    if name == "click":
                        if cur_click_id == same_click_id:
                            same_click_streak += 1
                        else:
                            same_click_id = cur_click_id
                            same_click_streak = 1
                    elif name not in ("note", "wait"):
                        same_click_id = None
                        same_click_streak = 0
                    entry["obs"] = result[:300]
            except Exception as e:
                errors += 1
                stuck[key] = stuck.get(key, 0) + 1
                if stuck[key] >= 2:
                    dead_keys.add((cur_base, key))
                result = scrub("error: " + str(e)[:300], secrets_used)
                try:
                    _note, _newp = POOL.sync_page(sid)
                    if _newp is not None:
                        page = _newp
                    if _note:
                        result = result + " · " + _note
                except Exception:
                    pass
                last_err = result
                entry["ok"] = False
                entry["obs"] = result
            t["steps"].append(entry)
            # extract_text is how the model reads a page, so the chunk it asked
            # for goes into the history whole (up to EXTRACT_HISTORY_MAX); other
            # action results stay a 300-char confirmation line.
            hist_cap = EXTRACT_HISTORY_MAX if name == "extract_text" else 300
            history.append(scrub("Action %s(%s) -> %s" % (name, json.dumps(args, ensure_ascii=False)[:300],
                                                          result[:hist_cap]), secrets_used))
            sig = name + json.dumps(args, ensure_ascii=False, sort_keys=True)
            repeats = repeats + 1 if sig == last_sig else 0
            last_sig = sig
            if repeats >= 1 or stuck.get(key, 0):
                history.append("WARNING: that action changed nothing on screen. Do not repeat it. "
                               "Read the page text (extract_text, or search_text for a word), use an element inside an "
                               "iframe (f<frame>:<n>), open the target address directly, press Enter, or "
                               "call finish with what you have.")
            if blocked >= 2:
                history.append("NOTE: two actions were refused because they repeat a dead click. "
                               "Stop trying this element: finish with what you have, or go to another address.")
            if step == budget - 3:
                history.append("NOTE: only a few steps remain. Finish now with the best answer you can state "
                               "from what is visible; if it is not there, call finish with success=false.")
            save(t)

            if name == "finish":
                t["status"] = "done" if args.get("success", True) else "failed"
                t["result"] = summary or "완료"
                if t["status"] == "failed":
                    # finish(success=false) is a failure too: keep why.  The note
                    # points at the work before this finish call, not at itself.
                    before = {"steps": (t.get("steps") or [])[:-1]}
                    t["error"] = summary or ("모델이 실패로 종료했습니다 — " + last_step_note(before))
                    t["result"] = t["error"]
                # A2UI v1.0 answer: the model's own structured answer when it is
                # usable, otherwise a card built from the answer and the page it
                # was read from.  Strings are scrubbed like every other line.
                try:
                    t["a2ui"] = a2ui_mod.scrub_tree(
                        a2ui_mod.build(t["result"], obs.get("url", ""), obs.get("title", ""),
                                       args.get("a2ui"), surface="task-" + tid),
                        lambda s: scrub(s, secrets_used))
                except Exception:
                    t["a2ui"] = []
                break
            if errors >= 3:
                t["status"] = "failed"
                t["error"] = ("3단계 연속 오류 — 마지막 오류: " + last_err[:240]) if last_err \
                    else ("3단계 연속 오류 — 마지막 동작: " + last_step_note(t))
                break
        else:
            t["status"] = "failed"
            t["error"] = "최대 단계(%d) 도달 — 마지막 동작: %s" % (budget, last_step_note(t))

        try:
            if page and not page.is_closed():
                final = page.screenshot(type="jpeg", quality=70)
                t["shot"] = final
                (DATA / "tasks" / tid / "latest.jpg").write_bytes(final)
        except Exception:
            pass
    except Exception as e:
        t["status"] = "failed"
        reason = scrub(str(e), secrets_used).strip() or (type(e).__name__ + " 예외")
        if isinstance(e, ModelGatewayError):
            # The model endpoint was down, not the page: keep this session's
            # cookies and open page, so running the same goal again continues
            # from where this stopped instead of from a logged-out blank tab.
            t["kept_session"] = True
            t["error"] = (reason + " · 세션은 유지되어 다시 실행하면 이어서 진행합니다"
                          + " — 마지막 동작: " + last_step_note(t))[:460]
        else:
            t["error"] = (reason[:280] + " — 마지막 동작: " + last_step_note(t))[:420]
        t["trace"] = traceback.format_exc()[-1500:]
        if not isinstance(e, ModelGatewayError):
            # a broken page must not poison the next task of this session
            POOL._close(sid)
    finally:
        if t["status"] == "failed" and not str(t.get("error") or "").strip():
            # belt and braces: no failed task may report an empty reason
            t["error"] = "실패 — 사유 기록 없음 (마지막 동작: %s)" % last_step_note(t)
        if not t.get("result") and t["status"] == "failed":
            t["result"] = t.get("error", "실패")
        if not t.get("a2ui"):
            # every finished task answers with a surface: a task that ran out of
            # steps or threw gets a card with its reason and last page too.
            try:
                last = (t.get("steps") or [{}])[-1]
                t["a2ui"] = a2ui_mod.scrub_tree(
                    a2ui_mod.build(str(t.get("result") or t.get("error") or ""),
                                   str(last.get("url") or ""), str(last.get("title") or ""),
                                   None, surface="task-" + tid),
                    lambda s: scrub(s, secrets_used))
            except Exception:
                t["a2ui"] = []
        if "shot" in t:
            (DATA / "tasks" / tid / "latest.jpg").write_bytes(t["shot"])
        t.pop("shot", None)
        # nothing decrypted (or written in the goal) may survive in the stored record
        if secrets_used:
            for key in ("result", "error", "goal", "trace"):
                if t.get(key):
                    t[key] = scrub(t[key], secrets_used)
            if t.get("a2ui"):
                t["a2ui"] = a2ui_mod.scrub_tree(t["a2ui"], lambda s: scrub(s, secrets_used))
            for line in t.get("steps", []):
                if line.get("detail"):
                    line["detail"] = scrub(line["detail"], secrets_used)
                if line.get("obs"):
                    line["obs"] = scrub(line["obs"], secrets_used)
            t.pop("secrets", None)
        t["route_used"] = route_used
        t["ended_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        t["elapsed_sec"] = int(time.time() - (BUSY["started"] or time.time()))
        try:
            watch_finish(t)
        except Exception:
            pass
        save(t)
        RAW_GOALS.pop(tid, None)
        RAW_SECRETS.pop(tid, None)
        BUSY["id"] = None
        BUSY["session"] = None
        BUSY["started"] = None


def worker() -> None:
    while True:
        try:
            tid = QUEUE.get(timeout=0.5)
        except queue.Empty:
            # no task: this is where the worker applies closes asked for by HTTP
            # and closes contexts nobody came back to. Without the sweep here an
            # idle session stayed open until the next task arrived, which kept a
            # Chromium context per quiet member alive for hours.
            try:
                POOL.apply_pending()
                POOL.sweep()
            except Exception:
                pass
            continue
        try:
            if TASKS.get(tid, {}).get("playbook"):
                run_playbook_task(tid)
            else:
                run_task(tid)
        except Exception:
            pass
        finally:
            try:
                POOL.apply_pending()
                POOL.sweep()
            except Exception:
                pass
            QUEUE.task_done()


load_watches()
threading.Thread(target=worker, daemon=True).start()
threading.Thread(target=watch_loop, daemon=True).start()


# ---------------------------------------------------------------- api
class NewTask(BaseModel):
    goal: str
    # None means "the caller sent no session id at all" (old legacy session);
    # an explicitly empty or bare-"agent-" id is refused in create_task.
    session_id: str | None = None
    actor_label: str = ""
    skill: str = ""
    # optional shorter step budget for this run (never above MAX_STEPS); a way to
    # make a cheap failing task on purpose, e.g. max_steps=1 for a check.
    max_steps: int | None = None
    # 2.5.0 bypass route: auto (default) | direct | tor | vpn.  `proxy` is an
    # optional per-request proxy URL for the vpn route; `tor_newnym` asks for a
    # fresh Tor exit (IP rotation) before the run.
    route: str | None = None
    proxy: str | None = None
    tor_newnym: bool | None = None


def task_view(t: dict, full: bool = True) -> dict:
    out = {k: v for k, v in t.items() if k != "shot"}
    if out.get("proxy"):
        # never hand proxy credentials back through the task list
        out["proxy"] = re.sub(r"//[^@/]+@", "//***@", str(out["proxy"]))
    # defence in depth: whatever is in memory, the API only ever hands out the
    # masked goal (old records included).
    out["goal"] = mask_goal(str(out.get("goal") or ""))[0]
    if out.get("status") == "failed" and not str(out.get("error") or "").strip():
        # Records written before 2.3.3 may carry an empty error; derive a reason
        # for display without rewriting the stored task.
        out["error"] = derived_error(t)
    if not full:
        out.pop("steps", None)
        out.pop("trace", None)
    return out


def derived_error(t: dict) -> str:
    """A reason for a failed task whose `error` was never written (old builds)."""
    if str(t.get("result") or "").strip():
        return "모델이 실패로 종료: " + str(t.get("result"))[:200]
    steps = t.get("steps") or []
    if len(steps) >= int(t.get("max_steps") or MAX_STEPS):
        return "최대 단계(%d) 도달 — 마지막 동작: %s" % (int(t.get("max_steps") or MAX_STEPS),
                                                     last_step_note(t))
    if not steps:
        return "실패 — 사유 미기록(구버전 기록)"
    return "실패 — 사유 미기록(구버전 기록) — 마지막 동작: " + last_step_note(t)


def by_recency(items) -> list:
    return sorted(items, key=lambda x: x.get("created_at", ""), reverse=True)


@app.get("/health")
def health() -> JSONResponse:
    caps = bypass_capabilities()
    return JSONResponse({"ok": True, "busy": BUSY["id"], "busy_session": BUSY["session"],
                         "public_url": public_url(), "model": LLM_MODEL,
                         "tasks": len(TASKS), "sessions": len(POOL.sessions),
                         "skills": len(load_skills()), "version": VERSION,
                         "playbooks": len(load_playbooks()),
                         "watches": len(WATCHES),
                         "vault": HAVE_AES,
                         "torReady": caps["torReady"],
                         "torControlReady": caps["torControlReady"],
                         "vpnReady": caps["vpnReady"],
                         "bypassRoutes": caps["bypassRoutes"],
                         "defaultRoute": caps["defaultRoute"],
                         "maxBypass": MAX_BYPASS,
                         "master_enabled": bool(MASTER_TOKEN)})


@app.get("/skills")
def list_skills(authorization: str = Header(default=""),
                x_master_token: str = Header(default="")):
    caller(authorization, x_master_token)
    items = load_skills()
    return JSONResponse({"ok": True, "skills": [skill_public(s) for s in items.values()],
                         "editable": True})


@app.post("/skills")
def upsert_skill(body: dict = Body(...), authorization: str = Header(default=""),
                 x_master_token: str = Header(default="")):
    """Create or replace one JSON skill. Owner only; live on the next request."""
    require_owner(authorization, x_master_token)
    clean, why = valid_skill(body)
    if not clean:
        raise HTTPException(400, why or "invalid skill")
    name = save_skill(clean)
    items = load_skills()
    s = items.get(clean["id"])
    return JSONResponse({"ok": True, "file": name,
                         "skill": skill_public(s) if s else clean})


@app.delete("/skills/{name}")
def remove_skill(name: str, authorization: str = Header(default=""),
                 x_master_token: str = Header(default="")):
    require_owner(authorization, x_master_token)
    if not delete_skill(name):
        raise HTTPException(404, "not found")
    return JSONResponse({"ok": True, "deleted": re.sub(r"[^a-z0-9_-]", "-", name.lower())[:40]})


@app.get("/sessions")
def list_sessions(authorization: str = Header(default=""),
                  x_master_token: str = Header(default="")):
    require_owner(authorization, x_master_token)
    live = {s["session_id"]: s for s in POOL.info()}
    agg: dict[str, dict] = {}
    for t in TASKS.values():
        sid = t.get("session_id", "legacy")
        a = agg.setdefault(sid, {"session_id": sid, "tasks": 0, "labels": [],
                                 "last_at": "", "flags": 0, "running": 0})
        a["tasks"] += 1
        lab = t.get("actor_label") or ""
        if lab and lab not in a["labels"]:
            a["labels"].append(lab)
        if t.get("created_at", "") > a["last_at"]:
            a["last_at"] = t.get("created_at", "")
        if t.get("flags"):
            a["flags"] += 1
        if t.get("status") in ("running", "queued"):
            a["running"] += 1
    for sid, s in live.items():
        a = agg.setdefault(sid, {"session_id": sid, "tasks": 0, "labels": [],
                                 "last_at": "", "flags": 0, "running": 0})
        a["context_open"] = True
        a["idle_sec"] = s["idle_sec"]
        a["live_url"] = s["live_url"]
    items = sorted(agg.values(), key=lambda x: x.get("last_at", ""), reverse=True)
    return JSONResponse({"ok": True, "sessions": items,
                         "idle_limit_sec": SESSION_IDLE_SEC,
                         "max_contexts": MAX_CONTEXTS})


@app.post("/sessions/close-idle")
def close_idle(idle_sec: int = 0,
               authorization: str = Header(default=""),
               x_master_token: str = Header(default="")):
    """Ask the worker to close every context idle longer than idle_sec.

    The wait is short: what is still open (for example the session that is
    running a task right now) comes back as `pending` and closes right after
    that task, instead of the handler closing a page under a running task.
    """
    require_owner(authorization, x_master_token)
    limit = int(idle_sec or 0) or SESSION_IDLE_SEC
    limit = max(0, min(limit, 30 * 86400))
    flagged = POOL.flag_idle(limit)
    deadline = time.time() + 3.0
    while time.time() < deadline and any(s in POOL.sessions for s in flagged):
        time.sleep(0.1)
    still = [s for s in flagged if s in POOL.sessions]
    return JSONResponse({"ok": True, "idle_sec": limit,
                         "closed": [s for s in flagged if s not in still],
                         "pending": still,
                         "open_now": len(POOL.sessions)})


@app.post("/sessions/{sid}/close")
def close_session(sid: str, authorization: str = Header(default=""),
                  x_master_token: str = Header(default="")):
    """Close one session's BrowserContext (cookies, tabs, memory)."""
    require_owner(authorization, x_master_token)
    target = clean_sid(sid)
    if target not in POOL.sessions:
        return JSONResponse({"ok": True, "session_id": target, "closed": False,
                             "reason": "not_open"})
    POOL.request_close(target)
    deadline = time.time() + 3.0
    while time.time() < deadline and target in POOL.sessions:
        time.sleep(0.1)
    closed = target not in POOL.sessions
    return JSONResponse({"ok": True, "session_id": target, "closed": closed,
                         "pending": (not closed),
                         "reason": "" if closed else "task_running_or_busy"})


@app.delete("/sessions/{sid}")
def delete_session(sid: str, authorization: str = Header(default=""),
                   x_master_token: str = Header(default="")):
    """On-demand immediate end of one session (2.6.0): DELETE alias of close."""
    return close_session(sid, authorization, x_master_token)


@app.get("/playbooks")
def list_playbooks(authorization: str = Header(default=""),
                   x_master_token: str = Header(default="")):
    caller(authorization, x_master_token)
    items = load_playbooks()
    return JSONResponse({"ok": True, "playbooks": [playbook_public(p) for p in items.values()]})


@app.post("/playbooks")
def upsert_playbook(body: dict = Body(...), authorization: str = Header(default=""),
                    x_master_token: str = Header(default="")):
    """Create or replace one fixed-pattern playbook (owner only, live next run)."""
    require_owner(authorization, x_master_token)
    raw = body if isinstance(body, dict) else {}
    pid = re.sub(r"[^a-z0-9_-]", "-", str(raw.get("id") or "").strip().lower())[:40]
    if not pid or not re.match(r"^[a-z0-9][a-z0-9_-]{0,39}$", pid):
        raise HTTPException(400, "bad_id")
    steps = raw.get("steps")
    if not isinstance(steps, list) or not steps:
        raise HTTPException(400, "steps_required")
    if len(steps) > 120:
        raise HTTPException(400, "too_many_steps")
    for s in steps:
        if not isinstance(s, dict) or s.get("op") not in PB_OPS:
            raise HTTPException(400, "bad_step_op")
    clean = {
        "id": pid,
        "name": str(raw.get("name") or pid)[:80],
        "desc": str(raw.get("desc") or raw.get("description") or "")[:300],
        "version": raw.get("version") or 1,
        "route": normalize_route(raw.get("route"), "direct") or "direct",
        "timeout_ms": int(raw.get("timeout_ms") or 30000),
        "vars": [str(v)[:40] for v in (raw.get("vars") or [])][:20],
        "steps": steps,
    }
    PLAYBOOK_DIR.mkdir(parents=True, exist_ok=True)
    path = PLAYBOOK_DIR / (pid + ".json")
    tmp = PLAYBOOK_DIR / ("." + pid + ".json.tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    load_playbooks(force=True)
    return JSONResponse({"ok": True, "playbook": pid, "steps": len(steps)})


class NewPlaybookRun(BaseModel):
    session_id: str | None = None
    actor_label: str = ""
    vars: dict | None = None
    route: str | None = None


@app.post("/playbooks/{pid}/run")
def run_playbook(pid: str, body: NewPlaybookRun = Body(default_factory=NewPlaybookRun),
                 authorization: str = Header(default=""),
                 x_master_token: str = Header(default=""),
                 x_vault_user: str = Header(default=""),
                 x_user_key: str = Header(default="")):
    """Queue a fixed-pattern playbook run (no LLM call) for one session."""
    role = caller(authorization, x_master_token)
    pb_id = re.sub(r"[^a-z0-9_-]", "-", (pid or "").strip().lower())[:40]
    pb = load_playbooks().get(pb_id)
    if not pb:
        raise HTTPException(404, "unknown playbook")
    bad_sid = session_error(body.session_id, provided=True)
    if bad_sid:
        raise HTTPException(400, bad_sid)
    sid = clean_sid(body.session_id)
    route_req = normalize_route(body.route, "") if body.route else ""
    if body.route and not route_req:
        raise HTTPException(400, "route must be auto|direct|tor|vpn")
    clean_vars: dict[str, str] = {}
    for k, v in list((body.vars or {}).items())[:20]:
        ck = re.sub(r"[^A-Za-z0-9_.-]", "_", str(k))[:40]
        cv = str(v)[:300]
        if ck and cv and "{{vault:" not in cv:
            clean_vars[ck] = cv
    tid = uuid.uuid4().hex[:10]
    t = {"id": tid, "goal": "playbook:" + pb_id, "status": "queued", "steps": [],
         "result": "", "error": "", "session_id": sid, "actor_label": clean_label(body.actor_label),
         "role": role, "skill": "", "playbook": pb_id, "playbook_vars": clean_vars,
         "flags": [], "max_steps": 1,
         "route": route_req or normalize_route(pb.get("route"), "") or "direct",
         "proxy": "", "tor_newnym": False,
         "vault_user": person_of(x_vault_user, x_user_key, sid),
         "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    TASKS[tid] = t
    (DATA / "tasks" / tid).mkdir(parents=True, exist_ok=True)
    save(t)
    QUEUE.put(tid)
    return JSONResponse({"id": tid, "status": "queued", "session_id": sid,
                         "playbook": pb_id, "role": role})


# ---------------------------------------------------------------- watches api
class WatchIn(BaseModel):
    name: str = ""
    url: str = ""
    goal: str = ""
    interval_min: int = 60
    enabled: bool = True
    session_id: str = ""
    route: str = ""


class WatchPatch(BaseModel):
    name: str | None = None
    url: str | None = None
    goal: str | None = None
    interval_min: int | None = None
    enabled: bool | None = None
    route: str | None = None


def person_of(x_vault_user: str, x_user_key: str, sid: str = "") -> str:
    return vault_user_key(x_vault_user or "", x_user_key or "", sid or "")


def clamp_interval(v: int) -> int:
    try:
        return max(WATCH_MIN_INTERVAL, min(int(v or 60), 7 * 24 * 60))
    except Exception:
        return 60


@app.get("/watches")
def list_watches(all: int = 0, session_id: str = "",
                 authorization: str = Header(default=""),
                 x_master_token: str = Header(default=""),
                 x_vault_user: str = Header(default=""),
                 x_user_key: str = Header(default="")):
    role = caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key, session_id)
    with WATCH_LOCK:
        raw = [dict(w) for w in WATCHES.values()]
    if role == "owner" and all:
        chosen = raw
    else:
        chosen = [w for w in raw if watch_own(w, key)]
    chosen.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return JSONResponse({"ok": True, "scope": "all" if (role == "owner" and all) else "mine",
                         "watches": [watch_public(w) for w in chosen]})


@app.post("/watches")
def create_watch(body: WatchIn,
                 authorization: str = Header(default=""),
                 x_master_token: str = Header(default=""),
                 x_vault_user: str = Header(default=""),
                 x_user_key: str = Header(default="")):
    caller(authorization, x_master_token)
    name = clean_label(body.name) or clean_label(body.goal)[:30] or "감시"
    url = str(body.url or "").strip()[:500]
    goal = str(body.goal or "").strip()[:1800]
    if not goal:
        raise HTTPException(400, "goal required")
    if url and not re.match(r"^https?://", url):
        raise HTTPException(400, "url must be http(s)")
    if url:
        try:
            check_public_url(url)
        except ValueError as e:
            raise HTTPException(400, str(e))
    wroute = normalize_route(body.route, "") if body.route else ""
    if body.route and not wroute:
        raise HTTPException(400, "route must be auto|direct|tor|vpn")
    bad_sid = session_error(body.session_id, provided=False)
    if bad_sid:
        raise HTTPException(400, bad_sid)
    key = person_of(x_vault_user, x_user_key, body.session_id)
    wid = uuid.uuid4().hex[:8]
    w = {"id": wid, "name": name, "url": url, "goal": goal,
         "interval_min": clamp_interval(body.interval_min),
         "enabled": bool(body.enabled), "user_key": key,
         "route": wroute or DEFAULT_ROUTE,
         "session_id": clean_sid(body.session_id) or ("watch-" + wid),
         "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
         "last_run_ts": 0, "last_run_at": "", "last_summary": "",
         "last_changed_at": "", "changed": False, "running": False}
    with WATCH_LOCK:
        WATCHES[wid] = w
        save_watches()
    return JSONResponse({"ok": True, "watch": watch_public(w)})


@app.patch("/watches/{wid}")
def patch_watch(wid: str, body: WatchPatch,
                authorization: str = Header(default=""),
                x_master_token: str = Header(default=""),
                x_vault_user: str = Header(default=""),
                x_user_key: str = Header(default="")):
    caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key)
    with WATCH_LOCK:
        w = WATCHES.get(wid)
        if not w or not watch_own(w, key):
            raise HTTPException(404, "not found")
        if body.name is not None:
            w["name"] = clean_label(body.name) or w.get("name", "")
        if body.url is not None:
            url = str(body.url).strip()[:500]
            if url and not re.match(r"^https?://", url):
                raise HTTPException(400, "url must be http(s)")
            w["url"] = url
        if body.goal is not None and str(body.goal).strip():
            w["goal"] = str(body.goal).strip()[:1800]
        if body.interval_min is not None:
            w["interval_min"] = clamp_interval(body.interval_min)
        if body.enabled is not None:
            w["enabled"] = bool(body.enabled)
        if body.route is not None:
            wr = normalize_route(body.route, "")
            if not wr:
                raise HTTPException(400, "route must be auto|direct|tor|vpn")
            w["route"] = wr
        save_watches()
        return JSONResponse({"ok": True, "watch": watch_public(w)})


@app.delete("/watches/{wid}")
def delete_watch(wid: str, authorization: str = Header(default=""),
                 x_master_token: str = Header(default=""),
                 x_vault_user: str = Header(default=""),
                 x_user_key: str = Header(default="")):
    caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key)
    with WATCH_LOCK:
        w = WATCHES.get(wid)
        if not w or not watch_own(w, key):
            raise HTTPException(404, "not found")
        WATCHES.pop(wid, None)
        save_watches()
    return JSONResponse({"ok": True, "deleted": wid})


@app.post("/watches/{wid}/run")
def run_watch(wid: str, authorization: str = Header(default=""),
              x_master_token: str = Header(default=""),
              x_vault_user: str = Header(default=""),
              x_user_key: str = Header(default="")):
    caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key)
    with WATCH_LOCK:
        w = WATCHES.get(wid)
        if not w or not watch_own(w, key):
            raise HTTPException(404, "not found")
        if w.get("running"):
            return JSONResponse({"ok": False, "error": "already_running"}, status_code=409)
        tid = watch_enqueue(w, force=True)
        save_watches()
    return JSONResponse({"ok": True, "watch": watch_public(w), "task_id": tid})


# ---------------------------------------------------------------- vault api
@app.get("/vault")
def get_vault(authorization: str = Header(default=""),
              x_master_token: str = Header(default=""),
              x_vault_user: str = Header(default=""),
              x_user_key: str = Header(default=""),
              session_id: str = ""):
    """This caller's items only. Labels and masked previews; never a value."""
    caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key, session_id)
    items = vault_list(key)
    return JSONResponse({"ok": True, "items": items, "count": len(items)},
                        headers={"Cache-Control": "no-store"})


@app.post("/vault")
def put_vault(body: dict = Body(...),
              authorization: str = Header(default=""),
              x_master_token: str = Header(default=""),
              x_vault_user: str = Header(default=""),
              x_user_key: str = Header(default=""),
              session_id: str = ""):
    """Create or update one item. An empty field value keeps what is stored."""
    caller(authorization, x_master_token)
    if not HAVE_AES:
        raise HTTPException(500, "encryption unavailable")
    key = person_of(x_vault_user, x_user_key, session_id)
    kind = str(body.get("kind") or "login").strip().lower()
    if kind not in VAULT_KINDS:
        raise HTTPException(400, "bad kind")
    label = str(body.get("label") or "").strip()[:60] or "항목"
    site = str(body.get("site") or "").strip()[:120]
    raw_fields = body.get("fields") if isinstance(body.get("fields"), dict) else {}
    fields = {}
    for k, v in list(raw_fields.items())[:20]:
        fk = re.sub(r"[^a-z0-9_]", "", str(k).lower())[:30]
        if not fk:
            continue
        val = "" if v is None else str(v)[:4000]
        if val == "":
            continue          # blank means "leave it as it is"
        fields[fk] = val
    item_id = re.sub(r"[^a-z0-9_-]", "", str(body.get("id") or "").lower())[:40]
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    with VAULT_LOCK:
        doc = vault_load(key)
        items = [i for i in doc.get("items", []) if isinstance(i, dict)]
        item = None
        for i in items:
            if i.get("id") == item_id and item_id:
                item = i
                break
        if item is None:
            if not item_id:
                slug = re.sub(r"[^a-z0-9]", "", label.lower())[:12]
                item_id = slug or ("v" + secrets.token_hex(3))
                while any(i.get("id") == item_id for i in items):
                    item_id = "v" + secrets.token_hex(3)
            item = {"id": item_id, "fields": [], "created_at": now}
            items.append(item)
        item["label"] = label
        item["site"] = site
        item["kind"] = kind
        item["updated_at"] = now
        by_key = {f.get("key"): f for f in item.get("fields", []) if isinstance(f, dict)}
        for fk in [x for x in (body.get("delete_fields") or []) if isinstance(x, str)]:
            by_key.pop(fk, None)
        for fk, val in fields.items():
            by_key[fk] = {"key": fk, "enc": vault_seal(key, item["id"], fk, val),
                          "updated_at": now}
        item["fields"] = list(by_key.values())
        if not item["fields"]:
            items = [i for i in items if i is not item]
        doc["items"] = items
        vault_save(key, doc)
    out = next((i for i in vault_list(key) if i["id"] == item.get("id")), None)
    return JSONResponse({"ok": True, "item": out}, headers={"Cache-Control": "no-store"})


@app.delete("/vault/{item_id}")
def delete_vault(item_id: str, authorization: str = Header(default=""),
                 x_master_token: str = Header(default=""),
                 x_vault_user: str = Header(default=""),
                 x_user_key: str = Header(default=""),
                 session_id: str = ""):
    caller(authorization, x_master_token)
    key = person_of(x_vault_user, x_user_key, session_id)
    target = re.sub(r"[^a-z0-9_-]", "", (item_id or "").lower())[:40]
    with VAULT_LOCK:
        doc = vault_load(key)
        before = len(doc.get("items", []))
        doc["items"] = [i for i in doc.get("items", [])
                        if isinstance(i, dict) and i.get("id") != target]
        if len(doc["items"]) == before:
            raise HTTPException(404, "not found")
        vault_save(key, doc)
    return JSONResponse({"ok": True, "deleted": target})


@app.get("/tasks")
def list_tasks(all: int = 0, session_id: str = "", limit: int = 20,
               authorization: str = Header(default=""),
               x_master_token: str = Header(default="")):
    role = caller(authorization, x_master_token)
    limit = max(1, min(int(limit or 20), 200))
    # A plain JSON array, as before, so an older mini-app keeps working.
    # Scope and totals travel in headers; /sessions carries the aggregates.
    if role == "owner" and all:
        if session_id:
            items = [t for t in TASKS.values() if t.get("session_id") == clean_sid(session_id)]
        else:
            items = list(TASKS.values())
        items = by_recency(items)[:limit]
        return JSONResponse([task_view(t) for t in items], headers={
            "X-Scope": "all", "X-Role": role, "X-Total": str(len(TASKS))})
    sid = clean_sid(session_id)
    items = by_recency([t for t in TASKS.values() if t.get("session_id") == sid])[:limit]
    return JSONResponse([task_view(t) for t in items], headers={
        "X-Scope": "session", "X-Role": role, "X-Session": quote(sid, safe="")})


@app.post("/tasks")
def create_task(body: NewTask, authorization: str = Header(default=""),
                x_master_token: str = Header(default=""),
                x_vault_user: str = Header(default=""),
                x_user_key: str = Header(default="")):
    role = caller(authorization, x_master_token)
    goal = (body.goal or "").strip()
    if not goal:
        raise HTTPException(400, "goal required")
    bad_sid = session_error(body.session_id, provided=body.session_id is not None)
    if bad_sid:
        raise HTTPException(400, bad_sid)
    sid = clean_sid(body.session_id)
    label = clean_label(body.actor_label)
    skills = load_skills()
    skill_id = (body.skill or "").strip().lower()
    if skill_id and skill_id not in skills:
        raise HTTPException(400, "unknown skill")
    tid = uuid.uuid4().hex[:10]
    raw_goal = goal[:2000]
    shown_goal, goal_secrets = mask_goal(raw_goal)
    budget = MAX_STEPS
    if body.max_steps is not None:
        try:
            budget = max(1, min(int(body.max_steps), MAX_STEPS))
        except (TypeError, ValueError):
            budget = MAX_STEPS
    route_req = normalize_route(body.route, "") if body.route else ""
    if body.route and not route_req:
        raise HTTPException(400, "route must be auto|direct|tor|vpn")
    proxy_url, proxy_err = clean_proxy_url(body.proxy)
    if proxy_err:
        raise HTTPException(400, proxy_err)
    t = {"id": tid, "goal": shown_goal, "status": "queued", "steps": [],
         "result": "", "error": "", "session_id": sid, "actor_label": label,
         "role": role, "skill": skill_id, "flags": risk_flags(raw_goal),
         "max_steps": budget,
         "route": route_req or DEFAULT_ROUTE,
         "proxy": proxy_url,
         "tor_newnym": bool(body.tor_newnym),
         "vault_user": person_of(x_vault_user, x_user_key, sid),
         "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    RAW_GOALS[tid] = raw_goal
    RAW_SECRETS[tid] = goal_secrets
    TASKS[tid] = t
    (DATA / "tasks" / tid).mkdir(parents=True, exist_ok=True)
    save(t)
    QUEUE.put(tid)
    return JSONResponse({"id": tid, "status": "queued", "session_id": sid,
                         "skill": skill_id, "role": role})


def own_task(tid: str, role: str, session_id: str) -> dict:
    t = TASKS.get(tid)
    if not t:
        raise HTTPException(404, "not found")
    if role != "owner" and t.get("session_id") != clean_sid(session_id):
        raise HTTPException(404, "not found")   # do not confirm that it exists
    return t


@app.get("/tasks/{tid}")
def get_task(tid: str, session_id: str = "",
             authorization: str = Header(default=""),
             x_master_token: str = Header(default="")):
    role = caller(authorization, x_master_token)
    return JSONResponse(task_view(own_task(tid, role, session_id)))


@app.get("/tasks/{tid}/screenshot")
def get_shot(tid: str, session_id: str = "",
             authorization: str = Header(default=""),
             x_master_token: str = Header(default="")):
    role = caller(authorization, x_master_token)
    own_task(tid, role, session_id)
    p = DATA / "tasks" / tid / "latest.jpg"
    if not p.exists():
        raise HTTPException(404, "no screenshot")
    return Response(p.read_bytes(), media_type="image/jpeg",
                    headers={"Cache-Control": "no-store"})


@app.post("/tasks/{tid}/stop")
def stop_task(tid: str, session_id: str = "",
              authorization: str = Header(default=""),
              x_master_token: str = Header(default="")):
    role = caller(authorization, x_master_token)
    t = own_task(tid, role, session_id)
    t["stop"] = True
    t["stopped_by"] = role
    if t["status"] == "queued":
        t["status"] = "stopped"
        t["result"] = "실행 전에 취소되었습니다."
    save(t)
    return JSONResponse({"id": tid, "status": t["status"], "stop": True, "by": role})


@app.post("/maintenance/mask-goals")
def maintenance_mask_goals(prune: str = "",
                           authorization: str = Header(default=""),
                           x_master_token: str = Header(default="")):
    """One-time (re-runnable) cleanup of goals and audit lines already stored.

    Owner only, idempotent.  The task count and every other field stay exactly
    as they were; only sensitive values become ***.
    """
    require_owner(authorization, x_master_token)
    scanned = 0
    changed_ids: list[str] = []
    fields = 0
    for t in TASKS.values():
        scanned += 1
        before_fields = fields
        raw_goal = str(t.get("goal") or "")
        masked, found = mask_goal(raw_goal)
        if masked != raw_goal:
            t["goal"] = masked
            fields += 1
        for key in ("result", "error", "trace"):
            if t.get(key):
                old = str(t[key])
                new = scrub_values(mask_goal(old)[0], found)
                if new != old:
                    t[key] = new
                    fields += 1
        for line in t.get("steps") or []:
            for key in ("detail", "obs"):
                if line.get(key):
                    old = str(line[key])
                    new = scrub_values(mask_goal(old)[0], found)
                    if new != old:
                        line[key] = new
                        fields += 1
        if fields != before_fields:
            changed_ids.append(t["id"])
            save(t)
    pruned: list[str] = []
    if prune:
        # remove throw-away tasks whose session id contains the given marker
        for tid in [k for k, t in TASKS.items() if prune in (t.get("session_id") or "")]:
            TASKS.pop(tid, None)
            RAW_GOALS.pop(tid, None)
            RAW_SECRETS.pop(tid, None)
            shutil.rmtree(DATA / "tasks" / tid, ignore_errors=True)
            pruned.append(tid)
    return JSONResponse({"ok": True, "tasks": scanned, "changed_tasks": len(changed_ids),
                         "changed_fields": fields, "ids": changed_ids, "pruned": pruned})


@app.get("/maintenance/audit")
def maintenance_audit(authorization: str = Header(default=""),
                      x_master_token: str = Header(default="")):
    """Read every task.json on disk and report any field the masker would still
    change.  Empty `leaks` is the proof that no plaintext is stored."""
    require_owner(authorization, x_master_token)
    files = 0
    leaks: list[dict] = []
    for path in sorted((DATA / "tasks").glob("*/task.json")):
        files += 1
        try:
            t = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            leaks.append({"id": path.parent.name, "field": "json", "error": str(e)[:80]})
            continue
        fields = [("goal", t.get("goal")), ("result", t.get("result")),
                  ("error", t.get("error")), ("trace", t.get("trace"))]
        for line in t.get("steps") or []:
            fields.append(("step.detail", line.get("detail")))
            fields.append(("step.obs", line.get("obs")))
        for name, val in fields:
            if not val:
                continue
            if mask_goal(str(val))[0] != str(val):
                leaks.append({"id": path.parent.name, "field": name})
    return JSONResponse({"ok": True, "files": files, "leak_count": len(leaks),
                         "leaks": leaks[:100]})


@app.get("/report")
def report(authorization: str = Header(default=""),
           x_master_token: str = Header(default="")):
    require_owner(authorization, x_master_token)
    lines = ["public_url: " + public_url(), "model: " + LLM_MODEL,
             "busy: " + str(BUSY["id"]), "tasks: %d" % len(TASKS),
             "sessions(live): %d" % len(POOL.sessions),
             "skills: " + ", ".join(sorted(load_skills())), ""]
    for t in by_recency(TASKS.values())[:8]:
        lines.append("## %s [%s] %s / %s / %s%s"
                     % (t["id"], t["status"], t.get("session_id", ""),
                        t.get("actor_label", "") or "-", t.get("role", ""),
                        (" / flag:" + ",".join(t["flags"])) if t.get("flags") else ""))
        lines.append("   goal: " + str(t.get("goal", ""))[:120])
        if t.get("result"):
            lines.append("   result: " + str(t["result"])[:400])
        if t.get("error"):
            lines.append("   error: " + str(t["error"])[:300])
        for s in t.get("steps", [])[:12]:
            lines.append("   %2d %-10s %s -> %s" % (s["n"], s["action"], s["detail"][:100],
                                                    str(s.get("obs", ""))[:100]))
        lines.append("")
    return Response("\n".join(lines), media_type="text/plain; charset=utf-8")
