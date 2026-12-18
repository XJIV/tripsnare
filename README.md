# tripsnare

[![tests](https://github.com/XJIV/tripsnare/actions/workflows/tests.yml/badge.svg)](https://github.com/XJIV/tripsnare/actions/workflows/tests.yml)

Three small, dependency-free Python tools for people who let AI coding agents (Claude Code, Cursor, Codex ...) work on real projects.

| Tool | What it stops |
|---|---|
| `guard.py` | An agent running a command or following a brief that touches files you protected (secrets, a live database, sealed results). |
| `freeze.py` | Moving the goalposts: lock a plan **before** you see the results, and prove later that it didn't change. |
| `polite_fetch.py` | Getting your IP banned: robots.txt, a minimum gap between fetches, and a hard stop on 429/403. |

Standard library only. Python 3.10+. Windows, macOS and Linux.

## Quick start

```bash
cp rules.example.json rules.json        # then edit it
python guard.py cmd "cat .env"          # -> guard: cmd REFUSED
python guard.py cmd "python app.py production.db --count"   # -> OK (allowed flag)
python guard.py brief agent_brief.md    # check instructions before launching an agent

python freeze.py add plan_v1.md "rules fixed before backtest"
python freeze.py verify                 # exit 1 if any frozen file changed

python -m unittest discover -s tests    # 23 offline tests
```

```python
from polite_fetch import PoliteFetcher
pf = PoliteFetcher("state/stamps.json", min_gap_minutes=60, pause_after_block_minutes=120)
r = pf.fetch("https://example.com/feed.xml")
print(r.ok, r.reason)
```

## Wire `guard.py` into your agent

Tell the agent in its rules file (CLAUDE.md, AGENTS.md ...):

> Before any command that reads data, run `python guard.py cmd "<command>"`. If it says REFUSED, stop and ask me.

For a hard check instead of a polite one, call it from a pre-tool hook (Claude Code `PreToolUse`, for example) and block on exit code 1.

## What `guard.py` catches
- protected names anywhere in a command, checked **piece by piece** (`;` `&&` `||` `|` and newlines)
- simple disguises: `'prod'+'uction.db'`, `se"cre"ts.json`, `^`-escapes
- wildcards aimed at a protected name: `*.env`, `prod*.db`, `secr?ts.json`
- climbing out of a safe folder: `snapshots/../production.db`
- an allow flag (`--count`) used next to a raw read tool (`sqlite3`, `cat`, `python -c` ...)
- briefs that say "Open X, never write" (the "never" comes too late) rather than "Never open X"
- rules that expire by themselves (`"until": "2027-01-31"`)

## What it does NOT catch (be honest with yourself)
It is a **tripwire, not a wall.** Code that builds a file name at run time, environment variables, symlinks and 8.3 short names can get past it. It catches honest mistakes, which is most of what agents do. Keep real secrets where the agent's user account cannot read them.

## How it compares
tripsnare is deliberately small: three files you can read in ten minutes, nothing to install, no network calls (except `polite_fetch.py`, which is the point). It is for catching everyday mistakes early.

If you need real isolation, run the agent in a container or virtual machine. If you need a policy engine, audit trail or ML-based action classifier, use a dedicated agent-security framework. These tools fit alongside those, not instead of them.

## Origin
Built while running several AI agents on long projects. Each rule here exists because something nearly went wrong without it.

## License
MIT. See LICENSE.
