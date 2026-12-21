# Contributing to `leowser`

Thank you for contributing to `leowser`.

## Guidelines

1. **Privacy First:** preserve redaction guarantees in `privacy.py`. Never log raw passwords,
   cookies, authorization headers, or personal identifiers.
2. **Safe A2UI Contracts:** changes to `a2ui.py` must sanitize untrusted DOM content and pass
   schema validation tests.
3. **Zero-Token First:** prefer deterministic JSON playbooks (`playbooks/`) and hot-reloadable
   skills (`skills/`) for repeatable tasks before invoking an LLM.
4. **Zero Private Leaks:** never commit real credentials, session states, private IPs, or personal
   domains.
5. **Apache-2.0 & DCO:** all commits must include a `Signed-off-by` trailer (`git commit -s`).

## Local development & tests

```bash
pip install -r requirements.txt
python3 -m py_compile main.py privacy.py a2ui.py tests/test_core.py
python3 -m unittest discover -s tests -v
```

## Pull request checklist

- [ ] Tests pass locally (`unittest`) and CI is green
- [ ] `privacy.py` redaction and `a2ui.py` safety checks remain intact
- [ ] No secrets, PII, or internal endpoints added
- [ ] Commit signed off with DCO (`git commit -s`)
