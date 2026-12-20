"""Bounded Shopify catalogue pilot: public JSON feeds only, robots.txt checked,
minimal response metadata, strict completeness, small ingest batches, no raw-body archives.
Requires the matching database guard migration. No automatic schedules in Sprint 1."""
from __future__ import annotations

import hashlib
import json
import statistics
import time
import urllib.robotparser
from urllib.parse import urlparse

import requests

from . import config, db

PAGE_LIMIT = 250
MAX_PRODUCT_PAGES = 21          # 5,000 products plus terminal page
MAX_COLLECTION_PAGES = 40        # 10,000 collections
# Only commercially relevant promotional collection membership is observed in the pilot.
MAX_MEMBERSHIP_PAGES = 50        # hard pilot budget across collection membership pages
MAX_PAGES_PER_COLLECTION = 40    # 10,000 products
SHOPIFY_FEED_CAP = 25000         # products.json stops at page 100; meta.json then reports 25,001
FULL_MIN_PRODUCTS = 100          # tier rule agreed 17 Dec 2026
LIGHT_FLOOR = 25
MEDIAN_FOR_SMALL = 150.0
SCANNER_VERSION = "shop-feeds 0.2-sprint1"
INGEST_BATCH = 25
PILOT_MAX_PRODUCTS = 5000


# ---------- minimal product payload ----------

def strip_product(p: dict) -> dict:
    fields = {"id", "title", "handle", "published_at", "created_at", "updated_at", "vendor", "product_type", "options", "variants"}
    variant_fields = {"id", "title", "option1", "option2", "option3", "sku", "model_number", "requires_shipping", "taxable",
                      "available", "price", "grams", "compare_at_price", "position", "product_id", "created_at", "updated_at"}
    p = {k: v for k, v in p.items() if k in fields}
    if not isinstance(p.get("variants"), list) or not p["variants"]:
        raise ValueError("Missing variant list; cannot prove product availability")
    p["variants"] = [{k: v for k, v in var.items() if k in variant_fields} for var in p["variants"]]
    for v in p["variants"]:
        if not {"id", "price", "available"}.issubset(v) or v["price"] is None or not isinstance(v["available"], bool):
            raise ValueError("Variant price or availability missing")
    return p


def strip_collection(c: dict) -> dict:
    return {k: v for k, v in c.items() if k != "image"}


# ---------- one store ----------

class Store:
    def __init__(self, run_id: int, target: dict):
        self.run_id = run_id
        self.domain_id = target["domain_id"]
        self.domain = target["domain"]
        self.override = target.get("override")
        self.base = f"https://{self.domain}"
        self.s = requests.Session()
        self.s.headers.update({"User-Agent": config.USER_AGENT, "Accept": "application/json, text/plain, */*"})
        self.last_request = 0.0
        self.stats = {"requests": 0, "bytes": 0, "http_errors": 0, "rate_limited": 0}
        self.rp: urllib.robotparser.RobotFileParser | None = None
        self.fetch_id: int | None = None

    # polite GET with retries on 429/5xx
    def get(self, path: str) -> tuple[requests.Response | None, float]:
        url = path if path.startswith("http") else self.base + path
        for attempt in range(4):
            wait = config.SECONDS_BETWEEN_REQUESTS - (time.time() - self.last_request)
            if wait > 0:
                time.sleep(wait)
            t0 = time.time()
            try:
                r = self.s.get(url, timeout=config.REQUEST_TIMEOUT, allow_redirects=True)
            except requests.RequestException:
                self.last_request = time.time()
                self.stats["http_errors"] += 1
                if attempt == 3:
                    return None, 0
                time.sleep(5 * (attempt + 1))
                continue
            self.last_request = time.time()
            self.stats["requests"] += 1
            self.stats["bytes"] += len(r.content)
            if r.status_code == 429:
                self.stats["rate_limited"] += 1
                time.sleep(min(int(r.headers.get("Retry-After", "30") or 30), 120))
                continue
            if r.status_code >= 500 and attempt < 3:
                self.stats["http_errors"] += 1
                time.sleep(10 * (attempt + 1))
                continue
            if r.status_code >= 400 and r.status_code != 404:
                self.stats["http_errors"] += 1
            # the store's real host (bare domain -> www., etc.)
            final = urlparse(r.url)
            if final.netloc and final.netloc != urlparse(self.base).netloc and path.startswith("/robots.txt"):
                self.base = f"{final.scheme}://{final.netloc}"
            return r, (time.time() - t0) * 1000
        return None, 0

    def allowed(self, path: str) -> bool:
        return self.rp is None or config.robots_ok(self.rp, self.base + path)

    def save_raw(self, kind: str, r: requests.Response, ms: float, body: bytes | None, page_no: int | None = None,
                 parse_status: str = "parsed", parse_error: str | None = None) -> int:
        sha = hashlib.sha256(body).hexdigest() if body is not None else None
        res = db._rpc("shop_save_raw", {"p_fetch_id": self.fetch_id, "p_domain_id": self.domain_id, "p_row": {
            "endpoint_kind": kind, "url": r.url, "page_no": page_no, "http_status": r.status_code,
            "response_headers": None, "content_type": r.headers.get("Content-Type"),
            "etag": r.headers.get("ETag"), "last_modified": r.headers.get("Last-Modified"), "bytes": len(r.content),
            "duration_ms": int(ms), "sha256": sha, "parse_status": parse_status, "parse_error": parse_error}})
        # Metadata only. No raw-body storage in Sprint 1.
        return res["id"]

    # ----- pieces -----

    def robots(self) -> None:
        r, ms = self.get("/robots.txt")
        if r is None or (r.status_code != 404 and (not r.ok or "html" in r.headers.get("Content-Type", ""))):
            raise RuntimeError("robots.txt unavailable or unreadable; scan stopped")
        text = r.text if r.ok else ""
        self.rp = urllib.robotparser.RobotFileParser()
        self.rp.parse(text.splitlines())
        raw_id = self.save_raw("robots", r, ms, text.encode()) if r is not None else None
        rules, agent = [], None
        for n, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            k, v = (x.strip() for x in line.split(":", 1))
            k = k.lower()
            if k == "user-agent":
                agent = v
            elif k in ("allow", "disallow", "crawl-delay", "sitemap"):
                rules.append({"user_agent": agent if k != "sitemap" else None, "directive": k.replace("-", "_"),
                              "value": v, "line_no": n})
        db._rpc("shop_ingest_file", {"p_fetch_id": self.fetch_id, "p_file": {
            "kind": "robots_txt", "url": self.base + "/robots.txt", "http_status": r.status_code if r is not None else None,
            "hash": hashlib.sha256(text.encode()).hexdigest() if text else None, "text": text[:200_000], "raw_id": raw_id},
            "p_robots_rules": rules})

    def json_get(self, kind: str, path: str, page_no: int | None = None, strip=None):
        if not self.allowed(path):
            return None, "robots_disallowed"
        r, ms = self.get(path)
        if r is None:
            return None, "network"
        if r.status_code != 200 or "json" not in r.headers.get("Content-Type", ""):
            self.save_raw(kind, r, ms, None, page_no, "skipped", f"status {r.status_code}")
            return None, f"status {r.status_code}"
        try:
            data = r.json()
        except ValueError as e:
            self.save_raw(kind, r, ms, None, page_no, "failed", str(e)[:200])
            return None, "bad json"
        stored = strip(data) if strip else data
        self.save_raw(kind, r, ms, json.dumps(stored, separators=(",", ":"), sort_keys=True).encode(), page_no)
        return stored, None

    def products_page(self, page: int):
        data, err = self.json_get("products", f"/products.json?limit={PAGE_LIMIT}&page={page}", page,
                                  strip=lambda d: {"products": [strip_product(p) for p in d["products"]]})
        return (data or {}).get("products"), err

    # ----- whole store -----

    def run(self) -> dict:
        started = db._rpc("shop_start_fetch", {"p_run_id": self.run_id, "p_domain_id": self.domain_id})
        if not started or started.get("skipped"):
            return {"domain": self.domain, "status": "skipped", "reason": (started or {}).get("reason", "not eligible")}
        self.fetch_id = started["fetch_id"]
        status, info = "complete", {}
        try:
            self.robots()
            info["fingerprints"] = "not_collected_in_sprint1"
            meta, err = self.json_get("meta", "/meta.json")
            if meta is None or not isinstance(meta, dict) or "published_products_count" not in meta or "published_collections_count" not in meta:
                status = "robots_disallowed" if err == "robots_disallowed" else "not_shopify"
                return self.finish(status, {**info, "error": err})
            expected = int(meta["published_products_count"])
            if not 100 <= expected <= PILOT_MAX_PRODUCTS:
                return self.finish("partial", {**info, "error": "outside pilot catalogue size", "products_expected": expected})

            first, err = self.products_page(1)
            if err or first is None:
                return self.finish("failed", {**info, "error": err or "missing products feed"})
            prices = [min(float(v["price"]) for v in p["variants"] if v.get("price") is not None)
                      for p in first if any(v.get("price") is not None for v in p.get("variants", []))]
            median = round(statistics.median(prices), 2) if prices else None
            if self.override:
                tier, reason = "full", f"override: {self.override}"
            elif expected >= FULL_MIN_PRODUCTS:
                tier, reason = "full", f"{expected} products"
            elif expected >= LIGHT_FLOOR and median is not None and median >= MEDIAN_FOR_SMALL:
                tier, reason = "full", f"{expected} products, median ${median}"
            else:
                tier, reason = "light", f"{expected} products, median ${median}"
            meta_raw = None
            db._rpc("shop_ingest_meta", {"p_fetch_id": self.fetch_id, "p_domain_id": self.domain_id, "p_meta": meta,
                                         "p_tier": {"tier": tier, "reason": reason, "median": median,
                                                    "override": self.override}, "p_raw_id": meta_raw})
            info.update(tier=tier, products_expected=expected,
                        collections_expected=int(meta["published_collections_count"]))

            products_complete = collections_complete = False
            if tier == "full":
                seen, page, batch, seen_ids, terminal = 0, 1, first, set(), False
                while batch is not None:
                    ids = [p["id"] for p in batch]
                    if len(set(ids)) != len(ids) or seen_ids.intersection(ids):
                        err = "duplicate product ids during pagination"
                        break
                    for i in range(0, len(batch), INGEST_BATCH):
                        db._rpc("shop_ingest_products", {"p_fetch_id": self.fetch_id, "p_products": batch[i:i+INGEST_BATCH]})
                    seen += len(batch)
                    seen_ids.update(p["id"] for p in batch)
                    if len(batch) < PAGE_LIMIT:
                        terminal = True
                        break
                    if page >= MAX_PRODUCT_PAGES:
                        break
                    page += 1
                    batch, err = self.products_page(page)
                    if err:
                        break
                # Stores over 25,000 products: the main feed stops there, so the rest is read from collection
                # feeds below, and removals are never inferred (we can't be sure we saw everything).
                feed_capped = seen >= SHOPIFY_FEED_CAP or expected > SHOPIFY_FEED_CAP
                products_complete = err is None and terminal and len(seen_ids) == expected and seen == expected and not feed_capped
                info["products_seen"] = seen
                if feed_capped:
                    info["feed_capped"] = True

                cseen, page, cids, cterminal = 0, 1, set(), False
                while page <= MAX_COLLECTION_PAGES:
                    data, err = self.json_get("collections", f"/collections.json?limit={PAGE_LIMIT}&page={page}", page,
                                              strip=lambda d: {"collections": [strip_collection(c) for c in d["collections"]]})
                    cols = (data or {}).get("collections")
                    if err or not isinstance(cols, list):
                        break
                    ids = [c["id"] for c in cols]
                    if len(set(ids)) != len(ids) or cids.intersection(ids):
                        err = "duplicate collection ids"
                        break
                    cids.update(ids)
                    if cols:
                        db._rpc("shop_ingest_collections", {"p_fetch_id": self.fetch_id, "p_collections": cols})
                        cseen += len(cols)
                    if len(cols) < PAGE_LIMIT:
                        cterminal = True
                        break
                    page += 1
                collections_complete = err is None and cterminal and cseen == info["collections_expected"]
                info["collections_seen"] = cseen

                every = db._rpc("shop_tracked_collections", {"p_domain_id": self.domain_id, "p_all": True}) or []
                tracked = [c for c in every if c["collection_kind"] in {"sale", "clearance", "campaign", "seasonal", "multibuy", "discount_rule"}] if products_complete and collections_complete else []
                if feed_capped:  # largest collections first: they find the missing products fastest
                    tracked = sorted(every, key=lambda c: -(c.get("products_count") or 0))
                    info["products_from_collections"] = 0
                info.update(memberships_read=0, memberships_due=len(tracked), membership_pages=0)
                for c in tracked:
                    if info["membership_pages"] >= MAX_MEMBERSHIP_PAGES:
                        info["membership_budget_hit"] = True
                        break
                    ids, ok, terminal_membership = [], True, False
                    for page in range(1, MAX_PAGES_PER_COLLECTION + 1):
                        if info["membership_pages"] >= MAX_MEMBERSHIP_PAGES:
                            ok = False
                            break
                        data, err = self.json_get("collection_products",
                                                  f"/collections/{c['handle']}/products.json?limit={PAGE_LIMIT}&page={page}",
                                                  page, strip=(lambda d: {"products": [strip_product(p) for p in d.get("products", [])]})
                                                  if feed_capped else
                                                  (lambda d: {"products": [{"id": p["id"]} for p in d.get("products", [])]}))
                        if err:
                            ok = False
                            break
                        info["membership_pages"] += 1
                        if feed_capped:
                            new = [p for p in data.get("products", []) if p["id"] not in seen_ids]
                            if new:
                                db._rpc("shop_ingest_products", {"p_fetch_id": self.fetch_id, "p_products": new})
                                seen_ids.update(p["id"] for p in new)
                                info["products_from_collections"] += len(new)
                                info["products_seen"] += len(new)
                        got = [p["id"] for p in data.get("products", [])]
                        ids += got
                        if len(got) < PAGE_LIMIT:
                            terminal_membership = True
                            break
                    if ok and terminal_membership and len(ids) == len(set(ids)) and c.get("products_count") is not None and len(ids) == c["products_count"]:
                        try:
                            db._rpc("shop_ingest_membership", {"p_fetch_id": self.fetch_id, "p_handle": c["handle"],
                                                               "p_product_ids": ids})
                            db._rpc("shop_set_listed", {"p_fetch_id": self.fetch_id, "p_handle": c["handle"],
                                                        "p_count": len(set(ids))})
                            info["memberships_read"] += 1
                        except RuntimeError as e:  # one collection failing doesn't stop the store
                            info.setdefault("membership_errors", []).append(f"{c['handle']}: {str(e)[:120]}")

            info["sitemap_scan"] = "not_collected_in_sprint1"
            info["text_file_scan"] = "not_collected_in_sprint1"
            info.update(products_complete=products_complete, collections_complete=collections_complete,
                        products_proven_complete=products_complete, collections_proven_complete=collections_complete)
            return self.finish(("complete" if products_complete and collections_complete else "partial") if tier == "full" else "below_threshold", info)
        except Exception as e:  # keep going with other stores; the row says why
            return self.finish("failed", {**info, "error": f"{type(e).__name__}: {e}"[:500]})

    def finish(self, status: str, info: dict) -> dict:
        stats = {**self.stats, **info, "fetch_mode": info.get("tier", "meta_only") if status != "failed" else None,
                 "platform": "shopify" if status in ("complete", "below_threshold") else None,
                 "robots_allowed": status != "robots_disallowed",
                 "extra": {k: v for k, v in info.items() if k not in ("error",)}}
        res = db._rpc("shop_finish_fetch", {"p_fetch_id": self.fetch_id, "p_status": status, "p_stats": stats})
        return {"domain": self.domain, "status": status, **info, **self.stats, "finish": res}
