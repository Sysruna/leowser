import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from action_cache import ActionCache, cookie_scope

class ActionCacheTests(unittest.TestCase):
    def test_credential_fields_never_cached(self):
        ac = ActionCache()
        self.assertFalse(ac.put("https://example.com/*", "fill password", "input[type=password]"))
        self.assertTrue(ac.put("https://example.com/*", "click next", "button.next"))
        self.assertEqual(ac.get("https://example.com/*", "click next")["selector"], "button.next")
    def test_cookie_scope_etld1(self):
        self.assertEqual(cookie_scope("a.b.github.io"), "b.github.io")
        self.assertEqual(cookie_scope("shop.example.co.kr"), "example.co.kr")
