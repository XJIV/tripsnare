"""Offline tests for the kit. Run:  python -m unittest discover -s tests"""
import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import freeze  # noqa: E402
import guard  # noqa: E402
from polite_fetch import PoliteFetcher  # noqa: E402

RULES = json.loads((Path(__file__).resolve().parent.parent / "rules.example.json").read_text(encoding="utf-8"))
UTC = dt.timezone.utc


class GuardCmd(unittest.TestCase):
    def refused(self, cmd, today=dt.date(2026, 12, 18)):
        return bool(guard.check_cmd(cmd, RULES, today))

    def test_plain_ok(self):
        self.assertFalse(self.refused("python app.py --report"))

    def test_secret_refused(self):
        self.assertTrue(self.refused("cat .env"))

    def test_split_string_disguise(self):
        self.assertTrue(self.refused("python -c \"open('prod'+'uction.db')\""))

    def test_allow_flag_same_piece(self):
        self.assertFalse(self.refused("python app.py production.db --count"))

    def test_allow_flag_other_piece_does_not_clear(self):
        self.assertTrue(self.refused("python app.py --count; sqlite3 production.db"))

    def test_allow_flag_with_raw_read_tool(self):
        self.assertTrue(self.refused("sqlite3 production.db --count"))

    def test_flag_must_be_exact_word(self):
        self.assertTrue(self.refused("python app.py production.db --countx"))

    def test_wildcard_refused(self):
        self.assertTrue(self.refused("python app.py producti*.db --count"))

    def test_more_wildcards(self):
        self.assertTrue(self.refused("cat *.env"))
        self.assertTrue(self.refused("type secr?ts.json"))
        self.assertTrue(self.refused("python app.py snapshots/../prod*.db --count"))

    def test_safe_folder_escape_refused(self):
        self.assertTrue(self.refused("cat snapshots/../production.db"))
        self.assertTrue(self.refused("cat snapshots\\..\\production.db"))
        self.assertFalse(self.refused("ls *.py"))
        self.assertFalse(self.refused("python -m pytest tests/*"))

    def test_sqlite_readonly_uri_not_wildcard(self):
        self.assertFalse(self.refused("python app.py file:snapshots/production.db?mode=ro"))

    def test_safe_folder(self):
        self.assertFalse(self.refused("python report.py snapshots/production.db"))

    def test_until_date_expires(self):
        self.assertTrue(self.refused("cat results_holdout.csv", dt.date(2027, 1, 30)))
        self.assertFalse(self.refused("cat results_holdout.csv", dt.date(2027, 1, 31)))


class GuardBrief(unittest.TestCase):
    def probs(self, text):
        return guard.check_brief_text(text, RULES, dt.date(2026, 12, 18))

    def test_negation_before_name_ok(self):
        self.assertEqual(self.probs("Follow RULES.md.\nNever open .env or secrets.json."), [])

    def test_negation_after_name_refused(self):
        self.assertTrue(self.probs("Follow RULES.md.\nOpen .env, never write to it."))

    def test_guard_ok_line(self):
        text = "Follow RULES.md.\nGUARD-OK production.db because read-only count\nCount rows in production.db."
        self.assertEqual(self.probs(text), [])

    def test_must_mention(self):
        self.assertTrue(any("RULES.md" in p for p in self.probs("Do the task.")))


class Freeze(unittest.TestCase):
    def test_add_verify_change(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            plan, man = d / "plan.md", d / "FROZEN.json"
            plan.write_text("rule: buy when X", encoding="utf-8")
            self.assertTrue(freeze.add(plan, "before data", man)[0])
            self.assertFalse(freeze.add(plan, "again", man)[0])          # never re-frozen
            self.assertEqual(freeze.verify(man), [])
            plan.write_text("rule: buy when Y", encoding="utf-8")
            self.assertIn("CHANGED", freeze.verify(man)[0])
            plan.unlink()
            self.assertIn("MISSING", freeze.verify(man)[0])

    def test_missing_input(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(freeze.add(Path(d) / "nope.md", "", Path(d) / "F.json")[0])


class Polite(unittest.TestCase):
    def make(self, d, statuses, clock, robots=True):
        calls = []

        def get(url, ua, timeout):
            calls.append(url)
            return statuses.pop(0), b"data"
        pf = PoliteFetcher(Path(d) / "s.json", 60, 120, get=get, robots_ok=lambda u, a: robots, now=lambda: clock[0])
        return pf, calls

    def test_gap_and_block(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]
            pf, calls = self.make(d, [200, 429, 200], clock)
            self.assertTrue(pf.fetch("https://a.test/x").ok)
            clock[0] += dt.timedelta(minutes=30)
            self.assertIn("too soon", pf.fetch("https://a.test/x").reason)
            clock[0] += dt.timedelta(minutes=31)
            r = pf.fetch("https://a.test/x")
            self.assertIn("blocked (429)", r.reason)
            clock[0] += dt.timedelta(minutes=90)                      # gap passed, block pause not
            self.assertIn("blocked earlier", pf.fetch("https://a.test/x").reason)
            clock[0] += dt.timedelta(minutes=31)
            self.assertTrue(pf.fetch("https://a.test/x").ok)
            self.assertEqual(len(calls), 3)

    def test_sites_are_separate(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]
            pf, calls = self.make(d, [200, 200], clock)
            self.assertTrue(pf.fetch("https://a.test/x").ok)
            self.assertTrue(pf.fetch("https://b.test/x").ok)

    def test_robots_disallow(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]
            pf, calls = self.make(d, [200], clock, robots=False)
            self.assertIn("robots", pf.fetch("https://a.test/x").reason)
            self.assertEqual(calls, [])

    def test_attempt_recorded_even_if_network_fails(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]

            def boom(url, ua, t):
                raise OSError("timeout")
            pf = PoliteFetcher(Path(d) / "s.json", 60, 120, get=boom, robots_ok=lambda u, a: True,
                               now=lambda: clock[0])
            self.assertIn("network error", pf.fetch("https://a.test/x").reason)
            self.assertIn("too soon", pf.fetch("https://a.test/x").reason)


if __name__ == "__main__":
    unittest.main()
