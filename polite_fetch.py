"""polite_fetch.py - fetch a web page like a good guest: robots.txt, a minimum gap, and a hard stop when blocked.

    from polite_fetch import PoliteFetcher
    pf = PoliteFetcher("state/fetch_stamps.json", min_gap_minutes=60, pause_after_block_minutes=120)
    result = pf.fetch("https://example.com/calendar.xml")
    if result.ok: use(result.body)
    else: print(result.reason)          # e.g. "too soon: next fetch after 14:05"

Rules it follows, per site:
  * robots.txt is checked first, with your user agent and timeout; a disallowed path is never fetched.
    The robots.txt request counts as an attempt, so a blocked URL is not re-asked before the gap.
  * At most one attempt per min_gap_minutes. The attempt time is saved BEFORE the request, so a crash or a
    timeout still counts and a restart loop cannot hammer the site.
  * HTTP 429 (too many requests) or 403 (forbidden) = blocked: no retry, no other route, and a longer pause.
  * Times are saved atomically to a small JSON file, so the limits survive restarts.

This does not make scraping allowed. Read the site's terms first: many forbid automated access whatever
robots.txt says. Standard library only. The network parts are injectable, so the logic is testable offline.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
import urllib.error
import urllib.request
import urllib.robotparser
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

UTC = dt.timezone.utc


@dataclass
class Result:
    ok: bool
    body: bytes = b""
    status: int = 0
    reason: str = ""


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def next_allowed(stamp: dict, gap_min: float, block_min: float) -> dt.datetime | None:
    """earliest time the next attempt may happen (None = now is fine)"""
    times = []
    if stamp.get("fetched_at"):
        times.append(dt.datetime.fromisoformat(stamp["fetched_at"]) + dt.timedelta(minutes=gap_min))
    if stamp.get("blocked_at"):
        times.append(dt.datetime.fromisoformat(stamp["blocked_at"]) + dt.timedelta(minutes=block_min))
    return max(times) if times else None


def _default_get(url: str, user_agent: str, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""


def robots_allows(url: str, user_agent: str, timeout: float,
                  get: Callable[[str, str, float], tuple[int, bytes]] = _default_get) -> bool:
    """Read the site's robots.txt with OUR user agent and timeout, and ask if `url` may be fetched.
    404 or another 4xx = no robots.txt, so allowed. 401/403 = everything disallowed.
    5xx, a timeout or a network error = unknown, so not fetched (be safe)."""
    parts = urlsplit(url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    try:
        status, body = get(robots_url, user_agent, timeout)
    except OSError:
        return False
    if status in (401, 403):
        return False
    if 400 <= status < 500:
        return True
    if status != 200:
        return False
    rp = urllib.robotparser.RobotFileParser(robots_url)
    rp.parse(body.decode("utf-8", errors="replace").splitlines())
    return rp.can_fetch(user_agent, url)


class PoliteFetcher:
    def __init__(self, stamp_file: str | Path, min_gap_minutes: float = 60, pause_after_block_minutes: float = 120,
                 user_agent: str = "polite-fetch/1.0", timeout: float = 20,
                 get: Callable[[str, str, float], tuple[int, bytes]] = _default_get,
                 robots_ok: Callable[[str, str], bool] | None = None,
                 now: Callable[[], dt.datetime] = _now):
        self.stamp_file = Path(stamp_file)
        self.gap, self.block = min_gap_minutes, pause_after_block_minutes
        self.ua, self.timeout = user_agent, timeout
        self._get, self._now = get, now
        # default: robots.txt is read through the same get(), so it uses our user agent and timeout
        self._robots_ok = robots_ok or (lambda u, a: robots_allows(u, a, self.timeout, self._get))

    # --- stamps (one entry per site) ---
    def _read(self) -> dict:
        try:
            return json.loads(self.stamp_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _write(self, data: dict) -> None:
        self.stamp_file.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.stamp_file.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.stamp_file)

    def fetch(self, url: str) -> Result:
        site = urlsplit(url).netloc.lower()
        data = self._read()
        stamp = data.get(site, {})
        nxt = next_allowed(stamp, self.gap, self.block)
        now = self._now()
        if nxt and now < nxt:
            why = " (blocked earlier)" if stamp.get("blocked_at") else ""
            return Result(False, reason=f"too soon: next fetch after {nxt.astimezone():%H:%M}{why}")
        stamp["fetched_at"] = now.isoformat()             # recorded BEFORE any request, robots.txt included
        data[site] = stamp
        self._write(data)
        if not self._robots_ok(url, self.ua):
            return Result(False, reason="robots.txt disallows this URL (or could not be read)")
        try:
            status, body = self._get(url, self.ua, self.timeout)
        except OSError as e:
            return Result(False, reason=f"network error: {e}")
        if status in (403, 429):
            stamp["blocked_at"] = self._now().isoformat()
            data[site] = stamp
            self._write(data)
            return Result(False, status=status, reason=f"blocked ({status}): stopping, no retry")
        if status != 200:
            return Result(False, status=status, reason=f"HTTP {status}")
        return Result(True, body=body, status=status)
