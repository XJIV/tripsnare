# Changelog

## 18 December 2026

**Upgrade note:** if your `rules.json` uses allow flags (`"allow_if": ["--count"]`), add the commands they may clear, for example `"allow_cmd": ["python app.py"]`. Without `allow_cmd` the flags clear nothing, and `python guard.py list` warns you.

- `guard.py`: an allow flag now only clears a protected name when the command is one you listed in `allow_cmd`. This closes `/bin/cat`, `sudo -u`, `bash --norc`, brackets, `node -e` and similar bypasses at once.
- `guard.py`: redirects to or from a protected name (`< production.db`, `> production.db`) are always refused.
- `guard.py`: `.env2`, `.env_prod`, `id_rsa_old` are protected again; `.env.example` and `id_rsa.pub` are not.
- `hook.py`: new Claude Code `PreToolUse` adapter. It exits with 2 to block, checks file tools too, and blocks on any error.
- `freeze.py`: `verify` fails when `FROZEN.json` is missing or empty. New `digest` command.
- `polite_fetch.py`: robots.txt is read with your user agent and timeout, and counts as an attempt.
- CI runs on Windows and Linux.

All changes came from three outside reviews. Each finding got a test first.
