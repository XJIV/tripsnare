"""guard.py - a tripwire for AI coding agents. Check a command or an agent brief BEFORE it runs.

    python guard.py cmd "<command>"      exit 0 = OK, 1 = REFUSED
    python guard.py brief <file>         check an agent brief (instructions) before launching the agent
    python guard.py list                 print the rules in plain words
    add --rules <path> to use another rules file (default: rules.json next to this file)
    add --json for machine-readable output

The rules live in a JSON file (see rules.example.json):
  protected  files or names an agent must not touch. Each has "match" (names), "rule" (the reason),
             an optional "allow_if" (exact flags such as --count, or safe folder names), an optional
             "allow_cmd" (the exact commands those flags may clear, e.g. "python app.py") and an optional
             "until" date (ISO, e.g. "2027-01-31"), after which the rule switches off by itself.

How a command is checked:
  * It is split into pieces at ; & && | || newlines, $( ) and backticks, and each piece is judged alone, so
    an allowed flag in one piece cannot clear a protected name in another.
  * A safe folder clears a name only when the name sits inside it (snapshots/production.db).
  * Example and public copies (.env.example, .env.sample, id_rsa.pub) are not protected; .env.local is.
  * Simple disguises are undone: 'sec' + 'rets.db', se"cre"ts.db and ^-escapes are joined back.
  * A wildcard aimed at a protected name (secr*.db, secrets.d?) is refused even with an allow flag.
  * An allow flag clears a piece only when the piece IS one of the item's "allow_cmd" commands
    (e.g. "python app.py"): not cat, sudo, env, bash -c, a full path or a bracket in front of it. Without
    "allow_cmd", flags clear nothing. A name that is redirected (< name, > name) is never cleared.
How a brief is checked:
  * A line naming a protected item is fine only if a forbidding word (never / do not / no / without ...)
    comes BEFORE the name on that line: "Never open X" passes, "Open X, never write" does not, and neither
    does "Do not forget to open X".
  * "GUARD-OK <name> because <reason>" on its own line clears that name for the whole brief, on purpose and on record.

This is a TRIPWIRE, not a wall. It catches honest mistakes and simple shapes. Code that builds a file name at
run time, environment variables or short 8.3 names can still pass. Keep real secrets out of the agent's reach.
Every check adds one line to guard.log. The script never changes anything else. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEG = re.compile(r"\b(never|not|no|don't|do not|forbidden|without|nobody|refuse[sd]?|off-limits|must not)\b", re.I)
# pieces: ; & && | || newlines, and the inside of $( ), <( ), >( ) and `backticks`
SPLIT = re.compile(r";|&|\||\r?\n|[$<>]\(|\)|`")
# leading VAR=value assignments (LANG=C python app.py ...) are not a command of their own
ASSIGNMENTS = re.compile(r"^\s*(?:[a-z_]\w*=\S*\s+)*")
# the token just before a name is a redirect: < production.db, > production.db, 2>> ./production.db
REDIRECTED = re.compile(r"[<>]\s*[^\s<>]*$")
# "do not forget to open X" is an instruction, not a ban
DOUBLE_NEG = re.compile(r"\b(?:never|not|don't|do not|no)\s+(?:forget|fail|hesitate|neglect|skip|miss)\b", re.I)
# copies that are safe by convention: .env.example, id_rsa.pub ...
SAFE_SUFFIX = re.compile(r"\.(?:example|sample|template|dist|pub)\b")


# ---------- rules ----------
def load_rules(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    for it in data.get("protected", []):
        if not it.get("match") or not it.get("rule"):
            raise ValueError(f"every protected item needs 'match' and 'rule': {it}")
    return data


def active(rules: dict, today: dt.date | None = None) -> list[dict]:
    today = today or dt.date.today()
    out = []
    for it in rules.get("protected", []):
        until = it.get("until")
        if until and today >= dt.date.fromisoformat(until):
            continue
        out.append(it)
    return out


# ---------- matching ----------
def norm(text: str) -> str:
    """lower case; join split strings ('sec'+'rets.db', se"cre"ts.db) and drop quote/escape characters"""
    t = re.sub(r"['\"]\s*\+\s*['\"]", "", text)
    return re.sub(r"['\"`^]", "", t).lower()


def stems(it: dict) -> list[str]:
    out = []
    for m in it["match"]:
        s = m.lower().rsplit(".", 1)[0] if "." in m else m.lower()
        if len(s) >= 4 and " " not in s:
            out.append(s)
    return out


TOKEN = re.compile(r"[^\s'\"=(),;]+")


def wildcard_hits(low: str, it: dict) -> bool:
    """True if any wildcard token (with * ? or [) could match a protected name, e.g. prod*.db, *.env, sec?ets.json.
    A token that is only wildcards and a bare extension (*.py, *) never counts, so ordinary globs stay usable."""
    for tok in TOKEN.findall(low):
        if not re.search(r"[*?\[]", tok):
            continue
        base = re.split(r"[/\\]", tok)[-1]
        if len(re.sub(r"[*?\[\].]", "", base)) < 3:          # e.g. "*", "*.*", "*.db": too broad to judge
            continue
        if any(fnmatch.fnmatch(m.lower(), base) for m in it["match"]):
            return True
    return any(re.search(re.escape(s) + r"[\w.]*[*?\[]", low) for s in stems(it))


def name_spots(low: str, name: str) -> list[int]:
    """Where a protected name appears as a file name. .env matches .env, .env.local, .env2 and .env_prod;
    not .environment (a letter means a different word), .env.example or .env.sample."""
    out = []
    for mo in re.finditer(re.escape(name.lower()), low):
        rest = low[mo.end():]
        if re.match(r"[a-z]", rest) or SAFE_SUFFIX.match(rest):
            continue
        out.append(mo.start())
    return out


def inside_safe_folder(low: str, spots: list[int], places: list[str]) -> bool:
    """True only if EVERY spot of the name sits directly inside one of the safe folders."""
    if not places or not spots or ".." in low:              # no climbing out of a safe folder
        return False
    path = low.replace("\\", "/")
    folders = [p.replace("\\", "/").rstrip("/") + "/" for p in places]
    return all(any(re.search(r"(?<![\w.-])" + re.escape(f) + r"$", path[:i]) for f in folders) for i in spots)


def runs_allowed_cmd(low: str, cmds: list[str]) -> bool:
    """True if the piece IS one of the allowed commands (python app.py ...), not just mentions it.
    Anything in front of it (sudo, env, bash -c, a full path, a bracket) means it is not trusted."""
    rest = ASSIGNMENTS.sub("", low, count=1).rstrip()
    return any(rest == c or rest.startswith(c + " ") for c in cmds)


def redirected(low: str, spots: list[int]) -> bool:
    """True if any spot of the name is the target or source of a redirect (< name, > name, 2>> name)."""
    return any(REDIRECTED.search(low[:i]) for i in spots)


def flag_present(flag: str, piece: str) -> bool:
    return re.search(rf"(?<!\S){re.escape(flag.lower())}(?!\S)", piece) is not None


def hits(text: str, items: list[dict], per_piece: bool) -> list[dict]:
    out: list[dict] = []
    for piece in (SPLIT.split(text) if per_piece else [text]):
        low = norm(piece)
        unglob = re.sub(r"\.db\?mode=ro\b", ".db", low)          # SQLite read-only URI, not a wildcard
        for it in items:
            spots = [i for m in it["match"] for i in name_spots(low, m)]
            globbed = wildcard_hits(unglob, it)
            if not (spots or globbed):
                continue
            allow = it.get("allow_if", [])
            flags = [a for a in allow if a.startswith("--")]
            places = [a.lower() for a in allow if not a.startswith("--")]
            cmds = [c.lower().strip() for c in it.get("allow_cmd", []) if c.strip()]
            # in a command, a flag clears the name only for an allowed command, and never for a redirect
            flag_ok = any(flag_present(f, low) for f in flags) and (
                not per_piece or (runs_allowed_cmd(low, cmds) and not redirected(low, spots)))
            ok = not globbed and (inside_safe_folder(low, spots, places) or flag_ok)
            if not ok and it not in out:
                out.append(it)
    return out


def negated_before(line: str, words: list[str]) -> bool:
    line = DOUBLE_NEG.sub(lambda mo: " " * len(mo.group(0)), line)     # keep positions, drop "do not forget"
    low = line.lower()
    pos = [low.find(w.lower()) for w in words if w.lower() in low]
    if not pos:
        return False
    first = min(pos)
    return any(m.start() < first for m in NEG.finditer(line))


# ---------- checks ----------
def check_cmd(cmd: str, rules: dict, today: dt.date | None = None) -> list[str]:
    return [it["rule"] for it in hits(cmd, active(rules, today), per_piece=True)]


def check_brief_text(text: str, rules: dict, today: dt.date | None = None) -> list[str]:
    lines = text.splitlines()
    oks = {m.group(1).lower() for ln in lines for m in re.finditer(r"GUARD-OK\s+(\S+)\s+because\s+\S+", ln)}
    probs = []
    for i, ln in enumerate(lines, 1):
        if "GUARD-OK" in ln:
            continue
        for it in hits(ln, active(rules, today), per_piece=False):
            if any(m.lower() in oks for m in it["match"]):
                continue
            if not negated_before(ln, it["match"]):
                probs.append(f"line {i}: {it['rule']}")
    for need in rules.get("brief_must_mention", []):
        if need.lower() not in text.lower():
            probs.append(f"brief does not mention '{need}'")
    return list(dict.fromkeys(probs))


def log(kind: str, what: str, result: str) -> None:
    try:
        with (HERE / "guard.log").open("a", encoding="utf-8") as f:
            f.write(f"{dt.datetime.now():%Y-%m-%d %H:%M} {kind} {what[:120]!r} -> {result}\n")
    except OSError:
        pass


def report(kind: str, what: str, probs: list[str], as_json: bool) -> int:
    res = "OK" if not probs else "REFUSED"
    log(kind, what, res)
    if as_json:
        print(json.dumps({"check": kind, "result": res, "problems": probs}))
    else:
        print(f"guard: {kind} {res}")
        for p in probs:
            print("  -", p)
    return 0 if not probs else 1


def show(rules: dict) -> int:
    print("PROTECTED (active today):")
    for it in active(rules):
        extra = f"  [until {it['until']}]" if it.get("until") else ""
        print(f"  - {', '.join(it['match'])}: {it['rule']}{extra}")
        flags = [a for a in it.get("allow_if", []) if a.startswith("--")]
        if flags and not it.get("allow_cmd"):
            print(f"    note: {', '.join(flags)} clear nothing until you add \"allow_cmd\" (e.g. [\"python app.py\"])")
        elif flags:
            print(f"    {', '.join(flags)} allowed only for: {', '.join(it['allow_cmd'])}")
    return 0


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    rules_path = HERE / "rules.json"
    if "--rules" in argv:
        i = argv.index("--rules")
        rules_path = Path(argv[i + 1])
        del argv[i:i + 2]
    if not rules_path.exists():
        print(f"guard: no rules file at {rules_path}. Copy rules.example.json to rules.json and edit it.")
        return 2
    rules = load_rules(rules_path)
    if not argv or argv[0] == "list":
        return show(rules)
    if argv[0] == "cmd" and len(argv) >= 2:
        cmd = " ".join(argv[1:])
        return report("cmd", cmd, check_cmd(cmd, rules), as_json)
    if argv[0] == "brief" and len(argv) == 2:
        return report("brief", argv[1], check_brief_text(Path(argv[1]).read_text(encoding="utf-8"), rules), as_json)
    print(__doc__)
    return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
