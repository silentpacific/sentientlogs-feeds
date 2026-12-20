"""Run the Shopify feed scanner (ledger_scanner/shop_feeds.py).

  python shop_scan.py --domains a.com.au,b.com.au            # named stores
  python shop_scan.py --mode new --shard 3 --shards 10       # stores never scanned, shard 3 of 10
  python shop_scan.py --mode weekly|daily --shard 0 --shards 10
Modes come from the database function shop_targets_v2: new = never scanned; weekly = not scanned for 6 days;
daily = stores on a watchlist or set as someone's own store, not scanned for 20 hours.
Stores are scanned side by side (one thread each, 2 s between requests to the same site)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from ledger_scanner import db
from ledger_scanner.shop_feeds import SCANNER_VERSION, Store


def safe_run(arg):
    """One store's crash (even while saving its result) must never stop the run."""
    run_id, t = arg
    try:
        return Store(run_id, t).run()
    except Exception as e:
        return {"domain": t.get("domain") if isinstance(t, dict) else str(t), "status": "failed",
                "error": f"{type(e).__name__}: {e}"[:500]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--domains", default="", help="comma-separated; empty = all Shopify stores")
    ap.add_argument("--run-type", default="adhoc")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--mode", default="", help="new | weekly | daily (ignored when --domains is given)")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--limit", type=int, default=3)
    a = ap.parse_args()
    if a.workers != 1 or a.shards != 1 or a.shard != 0 or not 1 <= a.limit <= 3 or a.mode not in ("", "weekly"):
        ap.error("Sprint 1 pilot: weekly only, one worker, no sharding, 1–3 stores")
    domains = [d.strip().lower() for d in a.domains.split(",") if d.strip()] or None
    if domains and len(domains) > a.limit:
        ap.error("Too many explicit domains for pilot")
    if domains:
        targets = db._rpc("shop_targets", {"p_domains": domains}) or []
    else:
        targets = db._rpc("shop_targets_v2", {"p_mode": a.mode or "weekly", "p_shard": a.shard, "p_shards": a.shards, "p_limit": a.limit}) or []
    targets = targets[:a.limit]
    if domains and set(domains) != {t["domain"] for t in targets}:
        print("One or more requested domains did not pass pilot eligibility; no scan performed.")
        return 1
    if not targets:
        print("no stores to scan")
        return 0
    run_id = db._rpc("shop_start_run", {"p_run_type": a.run_type, "p_planned": len(targets),
                                        "p_git_sha": os.environ.get("GITHUB_SHA", ""),
                                        "p_scanner_version": SCANNER_VERSION})
    print(f"run {run_id}: {len(targets)} stores")
    results = []
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for res in ex.map(safe_run, [(run_id, t) for t in targets]):
            results.append(res)
            print(json.dumps(res, default=str))
    db._rpc("shop_finish_run", {"p_run_id": run_id, "p_stats": {
        "stores_done": sum(r["status"] in ("complete", "below_threshold") for r in results),
        "stores_failed": sum(r["status"] in ("failed", "partial") for r in results),
        "stores_skipped": sum(r["status"] not in ("complete", "below_threshold", "failed", "partial") for r in results),
        "requests_total": sum(r.get("requests", 0) for r in results),
        "bytes_total": sum(r.get("bytes", 0) for r in results),
        "rate_limited_total": sum(r.get("rate_limited", 0) for r in results)}})
    failed = sum(r["status"] not in ("complete", "below_threshold") for r in results)
    print(f"done: {len(results) - failed} ok, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
