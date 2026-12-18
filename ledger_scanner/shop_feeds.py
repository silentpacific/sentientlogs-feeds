"""Shopify public-feed scanner (17 Dec 2026). No AI, no page visits: robots.txt, meta.json, products.json,
collections.json, collection product lists, sitemaps and a few small text files. Everything is stored with history
by the shop_* database functions (db/046).

Rules kept from the main scanner: honest user agent, robots.txt obeyed for SentientLogsBot and LedgerBot, 2 seconds
between requests to a site, opted-out and refusing stores skipped (shop_targets)."""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import statistics
import time
import urllib.robotparser
from urllib.parse import urlparse, parse_qs

import requests

from . import config, db, fingerprint

PAGE_LIMIT = 250
MAX_PRODUCT_PAGES = 200          # 50,000 products
MAX_COLLECTION_PAGES = 40        # 10,000 collections
# Collection membership (17 Dec 2026: no 60-collection cap). Key kinds are read every scan; every other
# collection is read once a month, a quarter of them each week (by Shopify id), so a weekly run stays short.
WEEKLY_KINDS = {"sale", "clearance", "campaign", "seasonal", "multibuy", "new", "best_sellers", "brand", "discount_rule"}
ROTATION_SLICES = 4
MAX_MEMBERSHIP_PAGES = 1500      # safety stop per store per scan (~50 min at 2 s); hitting it is logged
MAX_PAGES_PER_COLLECTION = 40    # 10,000 products
SHOPIFY_FEED_CAP = 25000         # products.json stops at page 100; meta.json then reports 25,001
TEXT_FILES = [
    ("llms_txt", "/llms.txt"), ("llms_full_txt", "/llms-full.txt"), ("agents_md", "/agents.md"),
    ("ai_txt", "/ai.txt"), ("humans_txt", "/humans.txt"), ("security_txt", "/.well-known/security.txt"),
    ("apple_app_site_association", "/.well-known/apple-app-site-association"),
    ("android_assetlinks", "/.well-known/assetlinks.json"),
]
FULL_MIN_PRODUCTS = 100          # tier rule agreed 17 Dec 2026
LIGHT_FLOOR = 25
MEDIAN_FOR_SMALL = 150.0
SCANNER_VERSION = "shop-feeds 0.1"


# ---------- storage ----------

def upload_raw(key: str, body: bytes) -> bool:
    """Retries Supabase/Cloudflare hiccups (520s were seen on 17 Dec); a failed upload never stops a scan."""
    for attempt in range(3):
        try:
            r = requests.post(f"{config.SUPABASE_URL}/storage/v1/object/shop-raw/{key}",
                      headers={"Authorization": f"Bearer {config.SUPABASE_SERVICE_KEY}",
                               "apikey": config.SUPABASE_SERVICE_KEY,
                               "Content-Type": "application/gzip", "x-upsert": "true"},
                      data=gzip.compress(body), timeout=60)
            if r.ok:
                return True
        except requests.RequestException:
            pass
        time.sleep(5 * (attempt + 1))
    print(f"raw upload failed for {key}")
    return False


# ---------- image stripping (17 Dec 2026: no image data stored) ----------

def strip_product(p: dict) -> dict:
    p = {k: v for k, v in p.items() if k not in ("images", "image")}
    p["variants"] = [{k: v for k, v in var.items() if k != "featured_image"} for var in p.get("variants") or []]
    return p


def strip_collection(c: dict) -> dict:
    return {k: v for k, v in c.items() if k != "image"}


def strip_sitemap(xml: str) -> str:
    return re.sub(r"<image:image>.*?</image:image>", "", xml, flags=re.S)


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
            "response_headers": dict(r.headers), "content_type": r.headers.get("Content-Type"),
            "etag": r.headers.get("ETag"), "last_modified": r.headers.get("Last-Modified"), "bytes": len(r.content),
            "duration_ms": int(ms), "sha256": sha, "parse_status": parse_status, "parse_error": parse_error}})
        if body is not None and res.get("upload"):
            upload_raw(f"{self.domain_id}/{sha}.gz", body)
        return res["id"]

    # ----- pieces -----

    def robots(self) -> None:
        r, ms = self.get("/robots.txt")
        text = r.text if r is not None and r.ok and "html" not in r.headers.get("Content-Type", "") else ""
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
                                  strip=lambda d: {"products": [strip_product(p) for p in d.get("products", [])]})
        return (data or {}).get("products"), err

    def text_files(self) -> None:
        for kind, path in TEXT_FILES:
            if not self.allowed(path):
                continue
            r, ms = self.get(path)
            if r is None:
                continue
            ct = r.headers.get("Content-Type", "")
            ok = r.status_code == 200 and "text/html" not in ct and len(r.content) < 2_000_000
            raw_id = self.save_raw(kind, r, ms, r.content if ok else None, None, "parsed" if ok else "skipped")
            text = r.text if ok else None
            db._rpc("shop_ingest_file", {"p_fetch_id": self.fetch_id, "p_file": {
                "kind": kind, "url": r.url, "http_status": r.status_code,
                "hash": hashlib.sha256(r.content).hexdigest() if ok else None,
                "text": text[:200_000] if text else None, "raw_id": raw_id}, "p_robots_rules": None})

    def sitemaps(self) -> int:
        if not self.allowed("/sitemap.xml"):
            return 0
        r, ms = self.get("/sitemap.xml")
        if r is None or r.status_code != 200:
            return 0
        index = strip_sitemap(r.text)
        self.save_raw("sitemap_index", r, ms, index.encode())
        children = re.findall(r"<sitemap>.*?<loc>(.*?)</loc>", index, flags=re.S)
        files = [c.replace("&amp;", "&").strip() for c in children] or [r.url]
        n = 0
        for url in files:
            if url != r.url:
                path = url if url.startswith("http") else self.base + url
                if not self.allowed(urlparse(path).path):
                    continue
                cr, cms = self.get(path)
                if cr is None or cr.status_code != 200:
                    continue
                xml = strip_sitemap(cr.text)
                self.save_raw("sitemap_child", cr, cms, xml.encode())
            else:
                xml = index
            name = urlparse(url).path.rsplit("/", 1)[-1]
            m = re.match(r"sitemap_([a-z_]+?)(?:_\d+)?\.xml", name)
            kind = m.group(1) if m else "other"
            q = parse_qs(urlparse(url).query)
            urls = []
            for block in re.findall(r"<url>(.*?)</url>", xml, flags=re.S):
                loc = re.search(r"<loc>(.*?)</loc>", block, flags=re.S)
                if not loc:
                    continue
                loc = loc.group(1).replace("&amp;", "&").strip()
                lm = re.search(r"<lastmod>(.*?)</lastmod>", block)
                cf = re.search(r"<changefreq>(.*?)</changefreq>", block)
                alts = re.findall(r'<xhtml:link[^>]*hreflang="([^"]+)"[^>]*href="([^"]+)"', block)
                urls.append({"loc": loc, "lastmod": lm.group(1).strip() if lm else None,
                             "changefreq": cf.group(1).strip() if cf else None,
                             "hreflang": {h: u for h, u in alts} if alts else None,
                             "handle": urlparse(loc).path.rstrip("/").rsplit("/", 1)[-1]})
            for i in range(0, max(len(urls), 1), 2000):
                db._rpc("shop_ingest_sitemap", {"p_fetch_id": self.fetch_id, "p_file": {
                    "url": url, "kind": kind, "id_from": (q.get("from") or [None])[0], "id_to": (q.get("to") or [None])[0]},
                    "p_urls": urls[i:i + 2000]})
            n += len(urls)
        return n

    # ----- whole store -----

    def run(self) -> dict:
        started = db._rpc("shop_start_fetch", {"p_run_id": self.run_id, "p_domain_id": self.domain_id})
        self.fetch_id = started["fetch_id"]
        status, info = "complete", {}
        try:
            self.robots()
            try:
                info["fingerprints"] = fingerprint.run(self)
            except Exception as e:  # fingerprints never stop the product scan
                info["fingerprint_error"] = f"{type(e).__name__}: {e}"[:300]
            meta, err = self.json_get("meta", "/meta.json")
            if meta is None or "published_products_count" not in meta:
                status = "robots_disallowed" if err == "robots_disallowed" else "not_shopify"
                return self.finish(status, {**info, "error": err})
            expected = int(meta.get("published_products_count") or 0)

            first, err = self.products_page(1)
            prices = [min(float(v["price"]) for v in p["variants"] if v.get("price") is not None)
                      for p in (first or []) if p.get("variants")]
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
                        collections_expected=int(meta.get("published_collections_count") or 0))

            products_complete = collections_complete = False
            if tier == "full":
                seen, page, batch, seen_ids = 0, 1, first, set()
                while batch:
                    db._rpc("shop_ingest_products", {"p_fetch_id": self.fetch_id, "p_products": batch})
                    seen += len(batch)
                    seen_ids.update(p["id"] for p in batch)
                    if len(batch) < PAGE_LIMIT or page >= MAX_PRODUCT_PAGES:
                        break
                    page += 1
                    batch, err = self.products_page(page)
                    if err:
                        break
                # Stores over 25,000 products: the main feed stops there, so the rest is read from collection
                # feeds below, and removals are never inferred (we can't be sure we saw everything).
                feed_capped = seen >= SHOPIFY_FEED_CAP or expected > SHOPIFY_FEED_CAP
                products_complete = err is None and seen >= expected * 0.98 and not feed_capped
                info["products_seen"] = seen
                if feed_capped:
                    info["feed_capped"] = True

                cseen, page = 0, 1
                while page <= MAX_COLLECTION_PAGES:
                    data, err = self.json_get("collections", f"/collections.json?limit={PAGE_LIMIT}&page={page}", page,
                                              strip=lambda d: {"collections": [strip_collection(c) for c in d.get("collections", [])]})
                    cols = (data or {}).get("collections") or []
                    if cols:
                        db._rpc("shop_ingest_collections", {"p_fetch_id": self.fetch_id, "p_collections": cols})
                        cseen += len(cols)
                    if err or len(cols) < PAGE_LIMIT:
                        break
                    page += 1
                collections_complete = err is None
                info["collections_seen"] = cseen

                every = db._rpc("shop_tracked_collections", {"p_domain_id": self.domain_id, "p_all": True}) or []
                week_slice = int(time.strftime("%V")) % ROTATION_SLICES
                tracked = every if feed_capped else [
                    c for c in every if c["collection_kind"] in WEEKLY_KINDS
                    or int(c["shopify_collection_id"]) % ROTATION_SLICES == week_slice]
                if feed_capped:  # largest collections first: they find the missing products fastest
                    tracked = sorted(every, key=lambda c: -(c.get("products_count") or 0))
                    info["products_from_collections"] = 0
                info.update(memberships_read=0, memberships_due=len(tracked), membership_pages=0)
                for c in tracked:
                    if info["membership_pages"] >= MAX_MEMBERSHIP_PAGES:
                        info["membership_budget_hit"] = True
                        break
                    ids, ok = [], True
                    for page in range(1, MAX_PAGES_PER_COLLECTION + 1):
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
                            break
                    if ok:
                        try:
                            db._rpc("shop_ingest_membership", {"p_fetch_id": self.fetch_id, "p_handle": c["handle"],
                                                               "p_product_ids": ids})
                            db._rpc("shop_set_listed", {"p_fetch_id": self.fetch_id, "p_handle": c["handle"],
                                                        "p_count": len(set(ids))})
                            info["memberships_read"] += 1
                        except RuntimeError as e:  # one collection failing doesn't stop the store
                            info.setdefault("membership_errors", []).append(f"{c['handle']}: {str(e)[:120]}")

            info["sitemap_urls"] = self.sitemaps()
            self.text_files()
            info.update(products_complete=products_complete, collections_complete=collections_complete)
            return self.finish("complete" if tier == "full" else "below_threshold", info)
        except Exception as e:  # keep going with other stores; the row says why
            return self.finish("failed", {**info, "error": f"{type(e).__name__}: {e}"[:500]})

    def finish(self, status: str, info: dict) -> dict:
        stats = {**self.stats, **info, "fetch_mode": info.get("tier", "meta_only") if status != "failed" else None,
                 "platform": "shopify" if status in ("complete", "below_threshold") else None,
                 "robots_allowed": status != "robots_disallowed",
                 "extra": {k: v for k, v in info.items() if k not in ("error",)}}
        res = db._rpc("shop_finish_fetch", {"p_fetch_id": self.fetch_id, "p_status": status, "p_stats": stats})
        return {"domain": self.domain, "status": status, **info, **self.stats, "finish": res}
