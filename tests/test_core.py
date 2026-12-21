import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import privacy
import a2ui


def test_mask_goal_redacts_password():
    masked, found = privacy.mask_goal("login with password=MySecret123! on example.com")
    assert "MySecret123!" not in masked
    assert any("MySecret123!" in v for v in found)


def test_scrub_values_removes_secret():
    out = privacy.scrub_values("token is SuperSecretValue99", ["SuperSecretValue99"])
    assert "SuperSecretValue99" not in out


def test_a2ui_safe_url_blocks_javascript():
    assert a2ui.safe_url("javascript:alert(1)") == ""
    assert a2ui.safe_url("https://example.com") == "https://example.com"


def test_a2ui_build_returns_list():
    msgs = a2ui.build("Hello world", url="https://example.com", title="Test")
    assert isinstance(msgs, list) and len(msgs) > 0
