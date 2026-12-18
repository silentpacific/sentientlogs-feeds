"""Find Australian Shopify stores: for each unchecked site in the discovery list, read robots.txt, then /meta.json
(a public file every Shopify store serves). One store at a time per site, 2 seconds between its two requests.
Shopify stores are added to the database and picked up by the weekly scan. No AI.

  python probe.py --shard 3 --shards 10 --limit 6000"""
from __future__ import annotations

import argparse
import sys
import time
import urllib.robotparser
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests

from ledger_scanner import config, db


def probe(domain: str) -> dict:
    s = requests.Session()
    s.headers["User-Agent"] = config.USER_AGENT
    out = {"domain": domain, "result": "error", "final_domain": None, "detail": None}
    base = f"https://{domain}"
    try:
        rp = urllib.robotparser.RobotFileParser()
        try:
            r = s.get(base + "/robots.txt", timeout=10)
            rp.parse(r.text.splitlines() if r.status_code == 200 else [])
        except requests.RequestException:
            rp.parse([])
        if not config.robots_ok(rp, base + "/meta.json"):
            out["result"] = "robots_blocked"
            return out
        time.sleep(config.SECONDS_BETWEEN_REQUESTS)
        r = s.get(base + "/meta.json", timeout=15, allow_redirects=True)
        host = (urlparse(r.url).hostname or domain).lower()
        out["final_domain"] = host
        j = None
        if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
            try:
                j = r.json()
            except ValueError:
                j = None
        if isinstance(j, dict) and (j.get("myshopify_domain") or j.get("id") and "published_products_count" in j):
            out["result"] = "shopify"
            out["detail"] = {"products": j.get("published_products_count"), "name": (j.get("name") or "")[:200],
                             "currency": j.get("currency"), "country": j.get("country")}
        else:
            out["result"] = "not_shopify"
            out["detail"] = {"status": r.status_code}
    except requests.RequestException as e:
        out["detail"] = {"error": type(e).__name__}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--limit", type=int, default=6000)
    ap.add_argument("--workers", type=int, default=30)
    a = ap.parse_args()
    found, done = 0, 0
    while done < a.limit:  # the database hands out up to 1,000 sites per request; keep asking until none are left
        rows = db._rpc("shop_probe_targets", {"p_shard": a.shard, "p_shards": a.shards, "p_limit": min(1000, a.limit - done)}) or []
        domains = [r["domain"] for r in rows]
        if not domains:
            break
        print(f"{len(domains)} sites to check", flush=True)
        batch = []
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            for res in ex.map(probe, domains):
                batch.append(res)
                done += 1
                if len(batch) >= 100:
                    found += db._rpc("shop_probe_save", {"p_rows": batch}) or 0
                    batch = []
                    print(f"{done} checked, {found} new Shopify stores", flush=True)
        if batch:
            found += db._rpc("shop_probe_save", {"p_rows": batch}) or 0
    print(f"done: {done} checked, {found} new Shopify stores")
    return 0


if __name__ == "__main__":
    sys.exit(main())
