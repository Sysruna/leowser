import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import vision_guard


class VisionGuardTest(unittest.TestCase):
    def test_screen_hash_guard_escalates_on_3_repeats(self):
        g = vision_guard.ScreenHashGuard(max_repeats=3)
        self.assertFalse(g.observe("same page")["shouldEscalateHitl"])
        self.assertFalse(g.observe("same   page")["shouldEscalateHitl"])
        r3 = g.observe("same\npage")
        self.assertTrue(r3["shouldEscalateHitl"])
        self.assertEqual(r3["state"], "WAITING_HITL")
        self.assertEqual(g.observe("new page")["repeatCount"], 1)

    def test_active_vision_budget_conditional_and_capped(self):
        b = vision_guard.ActiveVisionBudget(max_crops=2, ocr_confidence_floor=0.75)
        self.assertFalse(b.should_invoke_crop(dom_text_failed=False, ocr_confidence=0.9)["allow"])
        self.assertTrue(b.should_invoke_crop(dom_text_failed=True)["allow"])
        self.assertTrue(b.should_invoke_crop(ocr_confidence=0.4)["allow"])
        r_cap = b.should_invoke_crop(dom_text_failed=True)
        self.assertFalse(r_cap["allow"])
        self.assertEqual(r_cap["reason"], "vision_budget_exhausted")

    def test_prepare_terminal_capture_cmd(self):
        self.assertEqual(vision_guard.prepare_terminal_capture_cmd("ls -la"), "clear; ls -la")
        self.assertEqual(vision_guard.prepare_terminal_capture_cmd("clear; top -n 1"), "clear; top -n 1")


if __name__ == "__main__":
    unittest.main()
