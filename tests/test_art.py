import random
import unittest

from src.core.art import BANNERS, SUBTITLE, greeting, pick_banner


class TestArt(unittest.TestCase):
    def test_count_and_distinct(self):
        self.assertEqual(len(BANNERS), 5)
        self.assertEqual(len(set(BANNERS)), 5)
        for b in BANNERS:
            self.assertTrue(b.strip())

    def test_shape_and_ascii(self):
        for b in BANNERS:
            lines = b.split("\n")
            self.assertLessEqual(len(lines), 12)
            for line in lines:
                self.assertLessEqual(len(line), 72)
                self.assertTrue(all(32 <= ord(c) < 127 for c in line), line)

    def test_deterministic(self):
        self.assertEqual(pick_banner(random.Random(0)), pick_banner(random.Random(0)))
        self.assertIn(pick_banner(), BANNERS)

    def test_greeting_has_subtitle(self):
        g = greeting(random.Random(1))
        self.assertIn(SUBTITLE, g)
        self.assertIn(pick_banner(random.Random(1)), g)


if __name__ == "__main__":
    unittest.main()
