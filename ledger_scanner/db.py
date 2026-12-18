"""Talks to ledger-db through Supabase's REST API with the service-role key (server-side only)."""
from __future__ import annotations

import requests

from . import config


RETRY_STATUS = {500, 502, 503, 504, 520, 522, 524}


def _rpc(name: str, payload: dict, attempts: int = 4):
    """Call a database function. A busy database (statement timeout 57014, 5xx, Cloudflare 52x) rolls the call back,
    so those are retried with a growing pause (30 Nov 2026: 4 parallel scan jobs hit timeouts and ~50 stores failed).
    A read timeout is not retried: the call may have gone through, and storing a scan twice is worse than once."""
    import time
    if not (config.SUPABASE_URL and config.SUPABASE_SERVICE_KEY):
        raise RuntimeError("SUPABASE_URL and SUPABASE_SERVICE_KEY must be set")
    for attempt in range(1, attempts + 1):
        r = requests.post(
            f"{config.SUPABASE_URL}/rest/v1/rpc/{name}",
            headers={"apikey": config.SUPABASE_SERVICE_KEY,
                     "Authorization": f"Bearer {config.SUPABASE_SERVICE_KEY}",
                     "Content-Type": "application/json"},
            json=payload, timeout=300,
        )
        if r.ok:
            return r.json() if r.text else None
        busy = r.status_code in RETRY_STATUS and (r.status_code != 500 or "57014" in r.text)
        if not busy or attempt == attempts:
            raise RuntimeError(f"{name} failed: {r.status_code} {r.text[:500]}")
        time.sleep(10 * attempt)


def _headers(extra: dict | None = None) -> dict:
    h = {"apikey": config.SUPABASE_SERVICE_KEY, "Authorization": f"Bearer {config.SUPABASE_SERVICE_KEY}",
         "Content-Type": "application/json"}
    h.update(extra or {})
