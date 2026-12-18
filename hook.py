"""hook.py - run guard.py as a Claude Code PreToolUse hook, so a refusal really blocks.

Claude Code sends each tool call as JSON on standard input. This script checks it against the same rules as
guard.py and answers the way hooks expect:
    exit 0  the tool may run
    exit 2  BLOCKED; the reason goes to standard error, and Claude Code shows it to the agent

What is checked:
    Bash                                  the whole command, exactly like `guard.py cmd`
    Read, Edit, MultiEdit, Write,
    NotebookEdit, Glob, Grep, LS          the file path or pattern the tool is aimed at
The text a tool writes (Write content, Edit strings) is NOT checked, so writing a .gitignore that lists
.env is fine. Bad input, a missing or broken rules file, or any crash also blocks (fail closed, exit 2).

Not covered: a search over a whole folder (Grep on ".", grep -r) reads files inside it, .env included, without
naming them. Use Claude Code's own deny rules, e.g. "Read(./.env)", for that.
If `python` is not on PATH the hook cannot start and nothing is blocked: use full paths, and test it once.

Setup in .claude/settings.json (use the full path to hook.py):
    {"hooks": {"PreToolUse": [{"matcher": "Bash|Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|LS",
        "hooks": [{"type": "command", "command": "python /full/path/to/hook.py"}]}]}}
Add --rules <path> to the command to use another rules file (default: rules.json next to guard.py).
Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path
from typing import TextIO

import guard

PATH_KEYS = ("file_path", "path", "notebook_path", "pattern", "glob")
PATTERN_TOOLS = {"Glob"}          # Grep's "pattern" is a regex over file contents, not a path


def targets(tool: str, tool_input: dict) -> list[str]:
    if tool == "Bash":
        return [str(tool_input.get("command", ""))]
    keys = [k for k in PATH_KEYS if k != "pattern" or tool in PATTERN_TOOLS]
    return [str(tool_input[k]) for k in keys if isinstance(tool_input.get(k), str)]


def decide(raw: str, rules: dict, err: TextIO, today: dt.date | None = None) -> int:
    try:
        event = json.loads(raw)
        tool = event["tool_name"]
        tool_input = event.get("tool_input") or {}
        if not isinstance(tool, str) or not isinstance(tool_input, dict):
            raise TypeError("unexpected shape")
    except (ValueError, KeyError, TypeError, AttributeError):
        print("guard hook: could not read the tool call, so it is blocked.", file=err)
        return 2
    problems: list[str] = []
    for text in targets(tool, tool_input):
        problems += guard.check_cmd(text, rules, today)
    problems = list(dict.fromkeys(problems))
    what = " | ".join(targets(tool, tool_input))
    guard.log(f"hook:{tool}", what, "REFUSED" if problems else "OK")
    if problems:
        print(f"guard: {tool} BLOCKED. Stop and ask the user.", file=err)
        for p in problems:
            print("  -", p, file=err)
        return 2
    return 0


def main(argv: list[str]) -> int:
    """Any failure blocks with exit 2. A crash would exit 1, which Claude Code does NOT treat as a block."""
    try:
        rules_path = guard.HERE / "rules.json"
        if "--rules" in argv:
            rules_path = Path(argv[argv.index("--rules") + 1])
        if not rules_path.exists():
            print(f"guard hook: no rules file at {rules_path}, so every tool is blocked. "
                  "Copy rules.example.json to rules.json.", file=sys.stderr)
            return 2
        return decide(sys.stdin.read(), guard.load_rules(rules_path), sys.stderr)
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        print(f"guard hook: error ({type(e).__name__}: {e}), so the tool is blocked. "
              "Check rules.json and the hook setup.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
