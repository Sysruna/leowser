<p align="center">
  <img src="./assets/banner.svg" alt="leowser — Privacy-First Playwright Browser Agent" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/leowser/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/leowser/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/leowser/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Release-v0.2.2-6366f1?style=flat-square" alt="Release v0.2.2" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/leowser"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fleowser-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# leowser

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/leowser)

> **A lion-hearted, self-hosted browser agent for AI systems** — **Playwright** + **optional Tor SOCKS5 routing** + **zero-token JSON playbooks** + **secret/PII redaction (`privacy.py`)** + **safe A2UI component graphs (`a2ui.py`)**, all in a single Docker container.

[![CI](https://github.com/Sysruna/leowser/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/leowser/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Why leowser?
- **Single-container autonomy**: FastAPI + Playwright + embedded Tor daemon (`127.0.0.1:9050` + ControlPort `9051` `NEWNYM` rotation) with zero external SaaS dependency
- **Dual Routing (`direct` / `tor`)**: Switch per request between direct connections and privacy-preserving Tor routing
- **Zero-Token Playbooks (Stage 1)**: Run deterministic JSON workflows in `playbooks/` before spending any LLM tokens
- **Hot-Reload Skills**: Plain JSON skills in `skills/` seeded into `$DATA_DIR/skills` — edit without rebuilding
- **Privacy Guard (`privacy.py`)**: Automatically masks passwords, personal identifiers, and secret values across prompts, logs, and outputs
- **Safe A2UI Output (`a2ui.py`)**: Produces validated, URL-checked, size-clamped A2UI component graphs with sensitive-tree scrubbing

## Architecture
```
AI Agent / Caller
      │  HTTP (Bearer token + session_id)
      ▼
┌───────────────────── leowser ─────────────────────┐
│  FastAPI API (main.py)                            │
│   ├─ privacy.py  (mask prompts / scrub outputs)   │
│   ├─ playbooks/  (stage-1 zero-token JSON flows)  │
│   ├─ skills/     (hot-reload JSON capabilities)   │
│   ├─ a2ui.py     (safe UI component graph)        │
│   └─ Playwright  ──┬─ direct                      │
│                    └─ Tor SOCKS5 (9050 / 9051)    │
└───────────────────────────────────────────────────┘
```

## Quick Start
```bash
git clone https://github.com/Sysruna/leowser.git
cd leowser
cp .env.example .env
# Configure LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, MASTER_TOKEN, AGENT_TOKEN
docker compose -f docker-compose.example.yml up -d --build
```

## Project Layout
- `main.py` — FastAPI runtime, session lifecycle, Playwright controller, Tor circuit rotation, LLM loop
- `privacy.py` — Secret & PII redaction helpers
- `a2ui.py` — Safe A2UI component builder & sanitizer
- `skills/` — Hot-reload JSON skills seeded into `$DATA_DIR/skills`
- `playbooks/` — Deterministic stage-1 JSON playbooks (no LLM cost)
- `tests/test_core.py` — Unit tests for redaction and A2UI safety

## Responsible Use & Disclaimer
`leowser` is intended solely for lawful automation, testing, accessibility, and authorized personal workflows. Users are responsible for complying with target websites' terms of service and applicable laws.

## Part of the Sysruna Open Stack
- [fromfive](https://github.com/Sysruna/fromfive) · [rolemd](https://github.com/Sysruna/rolemd) · [vestmd](https://github.com/Sysruna/vestmd) · [agentapis](https://github.com/Sysruna/agentapis) · [syncdok](https://github.com/Sysruna/syncdok) · [ufq-id](https://github.com/Sysruna/ufq-id) · [vroker](https://github.com/Sysruna/vroker)

## License
[Apache-2.0](LICENSE) © 2026 Sysruna

## Pluggable Browser Engine Architecture & Legal Anti-Circumvention Policy

- **3-Tier Engine Compatibility**: separates deterministic zero-token playbooks (`Tier 0`), official Playwright MCP accessibility snapshots (`Tier 1`), and optional Stagehand / Browser Use / isolated Chromium visual sessions (`Tier 2`) inside a `gVisor (runsc)` container.
- **Strict Legal Compliance (KR Information and Communications Network Act Art. 48(4))**: `leowser` ships **zero** site-specific anti-bot bypasses, CAPTCHA solvers, consumer cookie scrapers, or TLS fingerprint spoofers. Whenever a target site presents 2FA, OTP, or CAPTCHA, `leowser` halts and delegates human verification via [`Sysruna/knokup`](https://github.com/Sysruna/knokup).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
