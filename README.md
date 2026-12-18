# tripsnare

[![tests](https://github.com/XJIV/tripsnare/actions/workflows/tests.yml/badge.svg)](https://github.com/XJIV/tripsnare/actions/workflows/tests.yml)

Small, dependency-free Python tools for people who let AI coding agents (Claude Code, Cursor, Codex ...) work on real projects.

| Tool | What it stops |
|---|---|
| `guard.py` | An agent running a command or following a brief that touches files you protected (secrets, a live database, sealed results). |
| `hook.py` | The same check as a Claude Code `PreToolUse` hook, so a refusal really blocks, file tools included. |
| `freeze.py` | Moving the goalposts: lock a plan **before** you see the results, and prove later that it didn't change. |
| `polite_fetch.py` | Getting your IP banned: robots.txt, a minimum gap between fetches, and a hard stop on 429/403. |

Standard library only. Python 3.10+. Tested on Windows and Linux on every push; nothing in it is platform-specific, so macOS should work too.

## Quick start

```bash
cp rules.example.json rules.json        # then edit it
python guard.py cmd "cat .env"          # -> guard: cmd REFUSED
python guard.py cmd "python app.py production.db --count"   # -> OK (allowed flag on an allowed command)
python guard.py cmd "cat production.db --count"            # -> REFUSED (cat is not an allowed command)
python guard.py brief agent_brief.md    # check instructions before launching an agent

python freeze.py add plan_v1.md "rules fixed before the test"
python freeze.py verify                 # exit 1 if a frozen file changed, or FROZEN.json is missing
python freeze.py digest                 # one hash to post somewhere you can't edit

python -m unittest discover -s tests    # offline tests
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

That is a polite check: the agent can forget. For a hard check in Claude Code, use `hook.py` as a `PreToolUse` hook. Put this in `.claude/settings.json` (full path to `hook.py`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|LS",
        "hooks": [{ "type": "command", "command": "python /full/path/to/hook.py" }]
      }
    ]
  }
}
```

Use the **full path to Python** too if `python` might not be on the agent's PATH: a hook that cannot start exits with a code other than 2, and then nothing is blocked. Test it once by hand; it should print BLOCKED and exit 2:

```bash
echo '{"tool_name":"Read","tool_input":{"file_path":".env"}}' | python /full/path/to/hook.py; echo "exit $?"
```

On Windows PowerShell:

```powershell
'{"tool_name":"Read","tool_input":{"file_path":".env"}}' | python C:\full\path\to\hook.py; "exit $LASTEXITCODE"
```

Claude Code sends each tool call as JSON on standard input. `hook.py` exits with **2** to block (exit 1 would only log an error and let the tool run) and tells the agent why. It checks shell commands **and** the path of file tools such as Read and Edit, which never run a shell command. A missing or broken rules file, unreadable input or any crash inside the hook blocks too.

Also add the agent's own deny rules for your secrets as a first wall, for example in `.claude/settings.json`:

```json
{ "permissions": { "deny": ["Read(./.env)", "Read(./.env.*)", "Read(./secrets.json)"] } }
```

Other agents: call `guard.py cmd` from whatever pre-command hook they offer, and treat exit code 1 as "block".

## Allow flags: name the command too

An allow flag such as `--count` only clears a protected name when the command is one you trust. List those commands in `allow_cmd`:

```json
{ "match": ["production.db"], "rule": "...", "allow_if": ["--count", "--health", "snapshots/"], "allow_cmd": ["python app.py"] }
```

`python app.py production.db --count` passes. Anything else with `--count` is refused, whatever is put in front of it. Without `allow_cmd` the flags clear nothing (`python guard.py list` warns you). Safe folders (`snapshots/`) don't need `allow_cmd`.

## What `guard.py` catches
- protected names anywhere in a command, checked **piece by piece** (`;` `&` `&&` `|` `||`, newlines, `$( )` and backticks)
- simple disguises: `'prod'+'uction.db'`, `se"cre"ts.json`, `^`-escapes
- wildcards aimed at a protected name: `*.env`, `prod*.db`, `secr?ts.json`
- climbing out of a safe folder: `snapshots/../production.db`; a safe folder only counts when the name is **inside** it (`snapshots/production.db`, not `production.db snapshots/`)
- an allow flag (`--count`) on any command except the ones you list in `allow_cmd`: `cat`, `sudo cat`, `/bin/cat`, `bash -c`, `node -e`, `( ... )` and so on are all refused
- a protected name used in a redirect: `< production.db`, `> production.db`
- briefs that look like a ban but aren't: "Do not forget to open X"
- briefs that say "Open X, never write" (the "never" comes too late) rather than "Never open X"
- rules that expire by themselves (`"until": "2027-01-31"`)

Example and public copies are not refused: `.env.example`, `.env.sample`, `.env.template`, `id_rsa.pub`. `.env.local` is.

## What it does NOT catch (be honest with yourself)
It is a **tripwire, not a wall.** Code that builds a file name at run time, environment variables, symlinks and 8.3 short names can get past it. Without `hook.py`, the agent's own file tools (Read, Edit ...) skip `guard.py` completely. Even with it, a search over a whole folder reads every file inside it: `Grep` on `.` or `grep -r API_KEY .` looks inside `.env` without ever naming it. Only the agent's own deny rules (`Read(./.env)` above) or file permissions cover that. It catches honest mistakes, which is most of what agents do. Keep real secrets where the agent's user account cannot read them.

`freeze.py` keeps **you** honest. Whoever can edit the plan can also edit `FROZEN.json`, so to convince someone else, the manifest has to leave your hands before the results exist: commit and push it, or post the `freeze.py digest` line somewhere with a date you can't change.

## How it compares
tripsnare is deliberately small: a few short files you can read in fifteen minutes, nothing to install, no network calls (except `polite_fetch.py`, which is the point). It is for catching everyday mistakes early.

If you need real isolation, run the agent in a container or virtual machine. If you need a policy engine, audit trail or ML-based action classifier, use a dedicated agent-security framework. These tools fit alongside those, not instead of them.

## Origin
Built while running several AI agents on long projects. Each rule here exists because something nearly went wrong without it.

## Changes
See [CHANGELOG.md](CHANGELOG.md).

## License
MIT. See LICENSE.
