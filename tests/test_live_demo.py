import sys, unittest
sys.path.insert(0, "deploy/render-live-demo")
import app

class Guardian(unittest.TestCase):
    def test_allow(self): self.assertEqual(app.guardian("zenodo_search", {"query": "agents"})[0], "ALLOW")
    def test_deny_tool(self): self.assertEqual(app.guardian("github_write", {"query": "x"})[0], "DENY")
    def test_deny_schema(self): self.assertEqual(app.guardian("zenodo_search", {"query": "x", "url": "y"})[0], "DENY")
    def test_deny_long(self): self.assertEqual(app.guardian("zenodo_search", {"query": "x" * 201})[0], "DENY")

class Budget(unittest.TestCase):
    def test_reserve_and_cap(self):
        b = app.Budget(); keys = [("day", 1.0)]
        self.assertTrue(b.reserve(keys, 0.0067)); self.assertFalse(b.reserve(keys, 0.02))
        b.settle(keys, 0.0067, 0.002); self.assertAlmostEqual(b.spent["day"], 0.002)

class Turn(unittest.TestCase):
    def test_mock_search_fixture(self):
        code, body = app.run_turn("Search Zenodo for latent communication", "s1", "127.0.0.1")
        self.assertEqual(code, 200); self.assertEqual(body["receipt"]["guardian"], "ALLOW")
        self.assertFalse(body["receipt"]["live"]); self.assertEqual(body["receipt"]["cost_usd"], 0.0)
        self.assertTrue(body["sources"][0]["doi"])
    def test_mock_infra_no_tool(self):
        code, body = app.run_turn("What infrastructure do you run in?", "s1", "127.0.0.1")
        self.assertEqual(code, 200); self.assertIsNone(body["receipt"]["tool"])
    def test_rate_limit(self):
        app.RATE.clear()
        self.assertTrue(all(app.rate_ok("10.0.0.1") for _ in range(6)))
        self.assertFalse(app.rate_ok("10.0.0.1"))

if __name__ == "__main__": unittest.main()
