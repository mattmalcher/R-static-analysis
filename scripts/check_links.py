#!/usr/bin/env python3
"""Check that every URL cited in the database (and its #anchor, for HTML pages)
resolves. Network access required; not part of the default test run."""
from __future__ import annotations

import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rsa_db import load_entries, load_sources  # noqa: E402

UA = {"User-Agent": "Mozilla/5.0 (link-check)"}


def fetch(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def main() -> int:
    urls: set[str] = {s["url"] for s in load_sources().values() if s.get("url")}
    for e in load_entries():
        for s in e.data.get("sources", []):
            for k in ("url", "docs"):
                if s.get(k):
                    urls.add(s[k])
        for ev in e.data.get("evidence") or []:
            urls.add(ev["url"])
    cache: dict[str, tuple[int, str]] = {}
    bad = 0
    skipped = sorted(u for u in urls if u.startswith("https://github.com"))
    for url in sorted(set(urls) - set(skipped)):
        base, _, anchor = url.partition("#")
        if base not in cache:
            cache[base] = fetch(base)
        status, body = cache[base]
        ok = status == 200
        if ok and anchor and "github.com" not in base:
            ok = re.search(r'id=["\']%s["\']' % re.escape(anchor), body) is not None
            if not ok:
                status = "anchor-missing"
        if not ok:
            bad += 1
            print(f"BROKEN {status} {url}")
    print(f"{len(urls)} urls, {len(skipped)} github.com urls skipped "
          "(GitHub refuses anonymous scripted page loads; they were read via git/API), "
          f"{bad} broken")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
