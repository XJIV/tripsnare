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

    def test_safe_folder_must_hold_the_name(self):
        # the safe folder only clears the protected name when the name sits inside it
        self.assertTrue(self.refused("cat production.db snapshots/"))
        self.assertTrue(self.refused("cp production.db snapshots/production.db"))
        self.assertFalse(self.refused("python report.py snapshots\\production.db"))
        self.assertFalse(self.refused("cp snapshots/production.db snapshots/production.db.bak"))

    def test_single_ampersand_and_subshells_split(self):
        self.assertTrue(self.refused("python app.py production.db --count & python dump.py production.db"))
        self.assertTrue(self.refused("python app.py --count $(cat production.db)"))
        self.assertTrue(self.refused("python app.py --count `cat production.db`"))
        self.assertFalse(self.refused("python app.py production.db --count 2>&1"))

    def test_example_and_public_files_not_refused(self):
        self.assertFalse(self.refused("cat .env.example"))
        self.assertFalse(self.refused("cp .env.sample .env.template"))
        self.assertFalse(self.refused("cat ~/.ssh/id_rsa.pub"))
        self.assertFalse(self.refused("echo $ENVIRONMENT.environment"))
        self.assertTrue(self.refused("cat .env.local"))
        self.assertTrue(self.refused("cat .env"))

    def test_read_tool_word_only_counts_as_a_command(self):
        self.assertFalse(self.refused("python app.py production.db --count --type summary"))
        self.assertTrue(self.refused("type production.db --count"))
        self.assertTrue(self.refused("sudo cat production.db --count"))

    def test_wrapped_read_tool_still_counts(self):
        for cmd in ["bash -c 'cat production.db' --count",
                    "sh -c \"cat production.db\" --count",
                    "env cat production.db --count",
                    "env -i LANG=C cat production.db --count",
                    "time cat production.db --count",
                    "nice -n 10 cat production.db --count",
                    "nohup cat production.db --count",
                    "command cat production.db --count",
                    "powershell -c Get-Content production.db --count",
                    "pwsh -NoProfile -Command Get-Content production.db --count",
                    "cmd /c type production.db --count",
                    "cmd.exe /c type production.db --count"]:
            self.assertTrue(self.refused(cmd), cmd)
        # only the exact allowed command is trusted; a wrapper in front of it is not
        self.assertTrue(self.refused("env LANG=C python app.py production.db --count"))
        self.assertFalse(self.refused("LANG=C python app.py production.db --count"))

    def test_flag_only_clears_an_allowed_command(self):
        for cmd in ["/bin/cat production.db --count",
                    "c\\at production.db --count",
                    "sudo -u root cat production.db --count",
                    "bash --norc -c 'cat production.db' --count",
                    "powershell -ExecutionPolicy Bypass -Command Get-Content production.db --count",
                    "env -u X cat production.db --count",
                    "timeout -s KILL 5 cat production.db --count",
                    "( cat production.db --count )",
                    "if true; then cat production.db --count; fi",
                    "{ cat production.db --count; }",
                    "node -e \"require('fs').readFileSync('production.db')\" --count",
                    "perl -e 'open F, \"production.db\"' --count",
                    "dd if=production.db --count",
                    "Copy-Item production.db stolen.db --count",
                    "python app.py.evil production.db --count",
                    "python evil.py production.db --count"]:
            self.assertTrue(self.refused(cmd), cmd)
        for cmd in ["python app.py production.db --count",
                    "  python app.py --health production.db",
                    "python app.py production.db --count & python app.py production.db --health"]:
            self.assertFalse(self.refused(cmd), cmd)

    def test_redirect_to_or_from_a_name_is_never_cleared(self):
        for cmd in ["python app.py --count < production.db",
                    "python app.py --count > production.db",
                    "python app.py --count 2>> production.db",
                    "python app.py --count >production.db"]:
            self.assertTrue(self.refused(cmd), cmd)

    def test_name_variants_still_protected(self):
        for cmd in ["cat .env2", "cat .env_prod", "cat ~/.ssh/id_rsa_old", "cat production.db1",
                    "cat production.db-journal"]:
            self.assertTrue(self.refused(cmd), cmd)
        self.assertFalse(self.refused("echo $ENVIRONMENT.environment"))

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

    def test_double_negative_is_not_a_ban(self):
        self.assertTrue(self.probs("Follow RULES.md.\nDo not forget to open production.db."))
        self.assertTrue(self.probs("Follow RULES.md.\nDon't hesitate to read .env first."))
        self.assertTrue(self.probs("Follow RULES.md.\nNever fail to check secrets.json."))
        self.assertEqual(self.probs("Follow RULES.md.\nDo not forget: never open production.db."), [])

    def test_must_mention(self):
        self.assertTrue(any("RULES.md" in p for p in self.probs("Do the task.")))


class Freeze(unittest.TestCase):
    def test_add_verify_change(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            plan, man = d / "plan.md", d / "FROZEN.json"
            plan.write_text("rule: email when X", encoding="utf-8")
            self.assertTrue(freeze.add(plan, "before data", man)[0])
            self.assertFalse(freeze.add(plan, "again", man)[0])          # never re-frozen
            self.assertEqual(freeze.verify(man), [])
            plan.write_text("rule: email when Y", encoding="utf-8")
            self.assertIn("CHANGED", freeze.verify(man)[0])
            plan.unlink()
            self.assertIn("MISSING", freeze.verify(man)[0])

    def test_missing_input(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(freeze.add(Path(d) / "nope.md", "", Path(d) / "F.json")[0])

    def test_verify_fails_without_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("not found", freeze.verify(Path(d) / "FROZEN.json")[0])
            empty = Path(d) / "EMPTY.json"
            empty.write_text('{"frozen": []}', encoding="utf-8")
            self.assertIn("nothing is frozen", freeze.verify(empty)[0])

    def test_digest_changes_with_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            man = d / "FROZEN.json"
            (d / "a.md").write_text("a", encoding="utf-8")
            (d / "b.md").write_text("b", encoding="utf-8")
            freeze.add(d / "a.md", "", man)
            first = freeze.digest(man)
            self.assertEqual(len(first), 64)
            self.assertEqual(first, freeze.digest(man))
            freeze.add(d / "b.md", "", man)
            self.assertNotEqual(first, freeze.digest(man))


class Hook(unittest.TestCase):
    """hook.py: the Claude Code PreToolUse adapter. Exit 2 blocks, 0 lets the tool run."""

    def run_hook(self, event):
        import io
        import hook  # noqa: E402
        err = io.StringIO()
        code = hook.decide(json.dumps(event), RULES, err, today=dt.date(2026, 12, 18))
        return code, err.getvalue()

    def test_bash_blocked_with_exit_2(self):
        code, err = self.run_hook({"tool_name": "Bash", "tool_input": {"command": "cat .env"}})
        self.assertEqual(code, 2)
        self.assertIn("Secrets", err)

    def test_bash_allowed(self):
        self.assertEqual(self.run_hook({"tool_name": "Bash", "tool_input": {"command": "ls"}})[0], 0)

    def test_file_tools_checked(self):
        self.assertEqual(self.run_hook({"tool_name": "Read", "tool_input": {"file_path": "/p/.env"}})[0], 2)
        self.assertEqual(self.run_hook({"tool_name": "Edit", "tool_input": {
            "file_path": "/p/secrets.json", "old_string": "a", "new_string": "b"}})[0], 2)
        self.assertEqual(self.run_hook({"tool_name": "Glob", "tool_input": {"pattern": "**/*.env"}})[0], 2)
        self.assertEqual(self.run_hook({"tool_name": "Read", "tool_input": {
            "file_path": "/p/snapshots/production.db"}})[0], 0)

    def test_file_content_not_checked(self):
        # writing a .gitignore that mentions .env is fine; only the target path counts
        code, _ = self.run_hook({"tool_name": "Write", "tool_input": {
            "file_path": "/p/.gitignore", "content": ".env\nsecrets.json\n"}})
        self.assertEqual(code, 0)

    def test_bad_input_blocks(self):
        import io
        import hook  # noqa: E402
        self.assertEqual(hook.decide("not json", RULES, io.StringIO()), 2)
        self.assertEqual(hook.decide('{"tool_name": "Read", "tool_input": "x"}', RULES, io.StringIO()), 2)
        self.assertEqual(hook.decide('["a list"]', RULES, io.StringIO()), 2)

    def test_broken_rules_file_blocks(self):
        import io
        import hook  # noqa: E402
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "rules.json"
            bad.write_text("{ not valid json", encoding="utf-8")
            err = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO('{"tool_name": "Bash", "tool_input": {"command": "ls"}}')), \
                    mock.patch("sys.stderr", err):
                self.assertEqual(hook.main(["--rules", str(bad)]), 2)
            self.assertIn("blocked", err.getvalue())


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

    def test_robots_check_counts_as_an_attempt(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]
            asked = []

            def robots(u, a):
                asked.append(u)
                return False
            pf = PoliteFetcher(Path(d) / "s.json", 60, 120, get=lambda u, a, t: (200, b""), robots_ok=robots,
                               now=lambda: clock[0])
            self.assertIn("robots", pf.fetch("https://a.test/x").reason)
            self.assertIn("too soon", pf.fetch("https://a.test/x").reason)   # no second robots.txt request
            self.assertEqual(len(asked), 1)

    def test_default_robots_uses_own_agent_and_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            clock = [dt.datetime(2026, 12, 18, 10, 0, tzinfo=UTC)]
            seen = []

            def get(url, ua, timeout):
                seen.append((url, ua, timeout))
                if url.endswith("/robots.txt"):
                    return 200, b"User-agent: *\nDisallow: /private\n"
                return 200, b"data"
            pf = PoliteFetcher(Path(d) / "s.json", 60, 120, user_agent="my-bot/2", timeout=7, get=get,
                               now=lambda: clock[0])
            self.assertIn("robots", pf.fetch("https://a.test/private/x").reason)
            self.assertEqual(seen[0], ("https://a.test/robots.txt", "my-bot/2", 7))
            clock[0] += dt.timedelta(minutes=61)
            self.assertTrue(pf.fetch("https://a.test/public").ok)

    def test_default_robots_status_rules(self):
        with tempfile.TemporaryDirectory() as d:
            for status, allowed in [(404, True), (403, False), (401, False), (500, False)]:
                pf = PoliteFetcher(Path(d) / f"s{status}.json", 60, 120,
                                   get=lambda u, a, t, s=status: (s, b"") if u.endswith("robots.txt") else (200, b"x"))
                self.assertEqual(pf.fetch("https://a.test/x").ok, allowed, status)
            def boom(u, a, t):
                raise OSError("timeout")
            pf = PoliteFetcher(Path(d) / "sx.json", 60, 120, get=boom)
            self.assertIn("robots", pf.fetch("https://a.test/x").reason)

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
