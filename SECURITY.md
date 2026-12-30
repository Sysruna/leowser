# Security Policy — `leowser`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/leowser/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/leowser)

## Reporting a vulnerability

Open a **private security advisory** on GitHub (Security → Advisories → Report a vulnerability).
Do not open a public issue or include exploit details in a pull request description.

Include the version or commit SHA, routing mode (`direct` or `tor`), configuration flags, reproduction
steps, actual behavior, and expected behavior.

| Stage | Target |
|---|---|
| Acknowledgement | 3 days |
| Triage and severity | 10 days |
| Fix or mitigation in `main` | 30 days (critical), 90 days (others) |
| Coordinated public disclosure | with the reporter, after a fix is available |

## Security guarantees

- **Privacy Guard (`privacy.py`):** passwords, tokens, and personal identifiers are redacted before
  returning logs, screenshots metadata, or A2UI payloads to callers or language models.
- **Safe A2UI (`a2ui.py`):** untrusted web content is converted into a validated component graph
  rather than arbitrary executable scripts or raw HTML injection.
- **Isolated Tor routing:** Tor SOCKS5 (`127.0.0.1:9050`) and ControlPort (`127.0.0.1:9051`) bind
  strictly to loopback inside the container.
- **Zero embedded secrets:** credentials and cookies belong to the operator runtime (`$DATA_DIR`)
  and are never committed to the repository.

## In scope

- Leakage of unredacted passwords, session cookies, tokens, or PII through `privacy.py`, API
  responses, or logs.
- SSRF, arbitrary file read/write, or container escape via playbooks, skills, or URL navigation.
- XSS / unsafe script execution in A2UI schema generation or rendering contracts.
- Exposure of Tor ControlPort or internal daemon ports outside loopback by default.

## Out of scope

- Upstream vulnerabilities in Playwright, Chromium, FastAPI, or Tor (report upstream).
- Operator misconfiguration exposing an unauthenticated container port directly to the public internet.

## Supported versions

| Version | Supported |
|---|---|
| `main` (`v0.1.x`) | yes |
