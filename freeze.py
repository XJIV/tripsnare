"""freeze.py - lock a plan BEFORE you see the results, and prove later that it was not changed.

    python freeze.py add <file> [note...]   record the file's sha256 in FROZEN.json (refuses if already frozen)
    python freeze.py verify                 check every frozen file; exit 1 if any changed or went missing
    python freeze.py list                   show what is frozen, when, and why
    python freeze.py digest                 print one sha256 of FROZEN.json, to post somewhere you can't edit

Why: when you test an idea (a pricing rule, a prompt, an A/B test), it is tempting to adjust the plan after a
peek at the data. Freezing the plan file first, then re-checking its hash before you read the result, makes
"I didn't move the goalposts" something you can check.

Limit: whoever can edit the plan can also edit FROZEN.json. On its own it keeps you honest with yourself.
To prove it to others, the manifest must leave your hands BEFORE the results exist: commit and push it,
or post the `digest` line somewhere with a date you can't change (a public commit, an email, a timestamp service).

FROZEN.json sits next to the files by default (--manifest <path> to change). Paths are stored relative to
the manifest, so the folder can be moved or shared. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load(manifest: Path) -> dict:
    if manifest.exists():
        return json.loads(manifest.read_text(encoding="utf-8"))
    return {"frozen": []}


def save(manifest: Path, data: dict) -> None:
    """atomic write: a crash never leaves a half-written manifest"""
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=manifest.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, manifest)


def rel(path: Path, manifest: Path) -> str:
    return os.path.relpath(path.resolve(), manifest.parent.resolve()).replace("\\", "/")


def add(file: Path, note: str, manifest: Path) -> tuple[bool, str]:
    if not file.is_file():
        return False, f"{file}: not a file"
    data = load(manifest)
    key = rel(file, manifest)
    if any(e["file"] == key for e in data["frozen"]):
        return False, f"{key}: already frozen. A frozen plan is never re-frozen; write a new version instead."
    data["frozen"].append({"file": key, "sha256": sha256(file),
                           "frozen_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                           "note": note})
    save(manifest, data)
    return True, f"{key}: frozen"


def verify(manifest: Path) -> list[str]:
    """Problems found; an empty list means every frozen file is unchanged.
    A missing or empty manifest is a problem too: a wrong path must never look like a pass."""
    if not manifest.is_file():
        return [f"{manifest}: not found. Wrong folder? Use --manifest <path>."]
    entries = load(manifest)["frozen"]
    if not entries:
        return [f"{manifest}: nothing is frozen yet"]
    bad = []
    for e in entries:
        p = (manifest.parent / e["file"])
        if not p.is_file():
            bad.append(f"{e['file']}: MISSING")
        elif sha256(p) != e["sha256"]:
            bad.append(f"{e['file']}: CHANGED since {e['frozen_at']}")
    return bad


def digest(manifest: Path) -> str:
    """one sha256 for the whole manifest: post it somewhere you can't edit later"""
    return sha256(manifest)


def main(argv: list[str]) -> int:
    manifest = Path("FROZEN.json")
    if "--manifest" in argv:
        i = argv.index("--manifest")
        manifest = Path(argv[i + 1])
        del argv[i:i + 2]
    if argv[:1] == ["add"] and len(argv) >= 2:
        ok, msg = add(Path(argv[1]), " ".join(argv[2:]), manifest)
        print(msg)
        return 0 if ok else 1
    if argv[:1] == ["verify"]:
        entries = load(manifest)["frozen"]
        bad = verify(manifest)
        print(f"freeze: {len(entries)} file(s) checked, {'OK' if not bad else 'PROBLEM'}")
        for b in bad:
            print("  -", b)
        return 0 if not bad else 1
    if argv[:1] == ["digest"]:
        if not manifest.is_file():
            print(f"freeze: no manifest at {manifest}")
            return 1
        print(digest(manifest))
        return 0
    if argv[:1] == ["list"]:
        for e in load(manifest)["frozen"]:
            print(f"- {e['file']}  {e['frozen_at']}  {e['note']}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
