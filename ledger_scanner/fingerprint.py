"""Store fingerprints (17 Dec 2026): one homepage read plus DNS, TLS certificate, certificate-transparency subdomains
and WHOIS. Every signal goes to shop.store_signals with history (db/047); the homepage and WHOIS text are archived.
No AI. Detection rules are plain patterns: add a line to RULES to recognise a new tool."""
from __future__ import annotations

import json
import re
import socket
import ssl
from html import unescape

import requests

from . import db

# (kind, key, pattern). A named group "id" is kept as the account/container id.
RULES: list[tuple[str, str, str]] = [
    # analytics and tag managers
    ("analytics", "ga4", r"gtag\(['\"]config['\"],\s*['\"](?P<id>G-[A-Z0-9]+)|['\"](?P<id2>G-[A-Z0-9]{6,})['\"]"),
    ("analytics", "gtm", r"(?P<id>GTM-[A-Z0-9]{4,})"),
    ("analytics", "universal_analytics", r"(?P<id>UA-\d{4,}-\d+)"),
    ("analytics", "clarity", r"clarity\.ms/tag/(?P<id>[a-z0-9]+)"),
    ("analytics", "hotjar", r"static\.hotjar\.com|hjid:\s*(?P<id>\d+)"),
    ("analytics", "heap", r"heap(?:analytics)?\.(?:com|io)"),
    ("analytics", "segment", r"cdn\.segment\.com"),
    ("analytics", "triple_whale", r"triplewhale|config\.gw\.tw"),
    ("analytics", "elevar", r"elevar"),
    ("analytics", "littledata", r"littledata"),
    # ad pixels
    ("pixel", "meta_pixel", r"fbq\(['\"]init['\"],\s*['\"](?P<id>\d{6,})|connect\.facebook\.net"),
    ("pixel", "tiktok", r"ttq\.load\(['\"](?P<id>[A-Z0-9]+)|analytics\.tiktok\.com"),
    ("pixel", "pinterest", r"pintrk\(['\"]load['\"],\s*['\"](?P<id>\d+)|s\.pinimg\.com/ct"),
    ("pixel", "snapchat", r"snaptr\(['\"]init['\"],\s*['\"](?P<id>[a-f0-9-]+)|sc-static\.net/scevent"),
    ("pixel", "google_ads", r"(?P<id>AW-\d{6,})"),
    ("pixel", "microsoft_uet", r"bat\.bing\.com"),
    ("pixel", "reddit", r"redditstatic\.com/ads|rdt\(['\"]init"),
    ("pixel", "linkedin", r"snap\.licdn\.com|_linkedin_partner_id"),
    ("pixel", "criteo", r"criteo\.(?:com|net)"),
    ("pixel", "taboola", r"taboola"),
    ("pixel", "outbrain", r"outbrain"),
    # email / SMS
    ("email", "klaviyo", r"klaviyo\.com[^\"']*company_id=(?P<id>[A-Za-z0-9]+)|klaviyo\.com"),
    ("email", "omnisend", r"omnisend"),
    ("email", "mailchimp", r"chimpstatic\.com|list-manage\.com"),
    ("email", "dotdigital", r"dotdigital|dmtrk\.net"),
    ("email", "attentive", r"attn\.tv|attentivemobile"),
    ("email", "postscript", r"postscript\.io"),
    ("email", "privy", r"privy\.com"),
    ("email", "justuno", r"justuno"),
    # reviews and UGC
    ("reviews", "yotpo", r"yotpo"), ("reviews", "okendo", r"okendo"), ("reviews", "judgeme", r"judge\.me"),
    ("reviews", "stamped", r"stamped\.io"), ("reviews", "reviews_io", r"reviews\.io|reviews\.co\.uk"),
    ("reviews", "trustpilot", r"trustpilot"), ("reviews", "loox", r"loox\.io"), ("reviews", "junip", r"junip"),
    ("reviews", "feefo", r"feefo"), ("reviews", "productreview", r"productreview\.com\.au"),
    ("reviews", "bazaarvoice", r"bazaarvoice"), ("reviews", "google_customer_reviews", r"merchantwidget|platform\.js\?onload=renderOptIn"),
    # pay later and payments
    ("bnpl", "afterpay", r"afterpay"), ("bnpl", "zip", r"zip\.co|zipmoney|quadpay"), ("bnpl", "klarna", r"klarna"),
    ("bnpl", "humm", r"humm|shophumm"), ("bnpl", "latitude", r"latitude(?:pay|financial)"),
    ("bnpl", "paypal_pay_later", r"paypal\.com/sdk|paypal-messages|pay later"), ("bnpl", "openpay", r"openpay"),
    ("bnpl", "laybuy", r"laybuy"), ("bnpl", "shop_pay_installments", r"shopify-installments|shop_pay_installments"),
    ("payments", "shop_pay", r"shop[-_ ]?pay"), ("payments", "apple_pay", r"apple[-_ ]?pay"),
    ("payments", "google_pay", r"google[-_ ]?pay|gpay"), ("payments", "stripe", r"js\.stripe\.com"),
    ("payments", "braintree", r"braintree"), ("payments", "adyen", r"adyen"),
    # support / chat
    ("support", "gorgias", r"gorgias"), ("support", "zendesk", r"zendesk|zdassets"), ("support", "intercom", r"intercom"),
    ("support", "tidio", r"tidio"), ("support", "livechat", r"livechatinc"), ("support", "freshdesk", r"freshdesk|freshchat|freshworks"),
    ("support", "tawk", r"tawk\.to"), ("support", "re_amaze", r"reamaze"), ("support", "kustomer", r"kustomer"),
    ("support", "richpanel", r"richpanel"), ("support", "whatsapp", r"wa\.me/|api\.whatsapp\.com"),
    # experimentation and personalisation
    ("testing", "optimizely", r"optimizely"), ("testing", "vwo", r"visualwebsiteoptimizer|vwo_"),
    ("testing", "google_optimize", r"googleoptimize|optimize\.google"), ("testing", "convert", r"convertexperiments|cdn-\d+\.convertexperiments"),
    ("testing", "ab_tasty", r"abtasty"), ("testing", "intelligems", r"intelligems"), ("testing", "nosto", r"nosto"),
    ("testing", "dynamic_yield", r"dynamicyield"), ("testing", "kameleoon", r"kameleoon"),
    # search and merchandising
    ("search", "algolia", r"algolia"), ("search", "searchanise", r"searchanise"), ("search", "boost_commerce", r"boost-pfs|boostcommerce"),
    ("search", "klevu", r"klevu"), ("search", "searchspring", r"searchspring"), ("search", "findify", r"findify"),
    ("merch", "rebuy", r"rebuyengine|rebuy"), ("merch", "limespot", r"limespot"),
    # loyalty, subscriptions, gift cards
    ("loyalty", "smile_io", r"smile\.io|smile-ui"), ("loyalty", "loyaltylion", r"loyaltylion"), ("loyalty", "yotpo_loyalty", r"swell|yotpo-loyalty"),
    ("loyalty", "rivo", r"rivo\.io"), ("loyalty", "growave", r"growave"),
    ("subscriptions", "recharge", r"rechargecdn|rechargepayments"), ("subscriptions", "skio", r"skio"),
    ("subscriptions", "appstle", r"appstle"), ("subscriptions", "seal", r"sealsubscriptions"),
    # consent / privacy
    ("consent", "onetrust", r"onetrust|cookielaw\.org"), ("consent", "cookiebot", r"cookiebot"),
    ("consent", "pandectes", r"pandectes"), ("consent", "consentmo", r"consentmo|cookie-consent-isense"),
    ("consent", "shopify_consent", r"customerPrivacy|privacy-banner"), ("consent", "termly", r"termly"),
    # shipping / returns / delivery promise
    ("shipping", "shippit", r"shippit"), ("shipping", "starshipit", r"starshipit"), ("shipping", "sendle", r"sendle"),
    ("shipping", "aftership", r"aftership"), ("returns", "loop_returns", r"loopreturns"), ("returns", "returnlogic", r"returnlogic"),
    ("returns", "rich_returns", r"richreturns"),
    # platform / front-end
    ("platform", "shopify", r"cdn\.shopify\.com|Shopify\.shop"), ("platform", "shopify_plus", r"checkout\.shopify\.com.*plus|shopify-plus"),
    ("platform", "woocommerce", r"woocommerce"), ("platform", "bigcommerce", r"bigcommerce"), ("platform", "magento", r"Mage\.Cookies|mage-init|/static/version\d+/|x-magento"),
    ("platform", "salesforce_cc", r"demandware"), ("platform", "neto_maropost", r"neto\.com\.au|maropost"),
    ("frontend", "hydrogen", r"hydrogen|oxygen"), ("frontend", "nextjs", r"__NEXT_DATA__|/_next/"), ("frontend", "nuxt", r"__NUXT__"),
    ("frontend", "react", r"data-reactroot|react-dom"), ("frontend", "vue", r"data-v-[a-f0-9]{8}"),
    ("cdn", "cloudflare", r"cdnjs\.cloudflare\.com|cdn-cgi"), ("cdn", "fastly", r"fastly"), ("cdn", "akamai", r"akamai"),
    # social proof / urgency / pop-ups
    ("cro", "fomo", r"usefomo"), ("cro", "hextom", r"hextom"), ("cro", "wheelio", r"wheelio"), ("cro", "spin_a_sale", r"spin-a-sale"),
    ("cro", "back_in_stock", r"back-in-stock|backinstock"), ("cro", "wishlist", r"wishlist"),
    ("cro", "bundles", r"bundler|fast-bundle|bundle-builder"), ("cro", "upsell", r"zipify|reconvert|aftersell|honeycomb"),
    ("cro", "store_locator", r"stockist|storemapper|store-locator|storelocator"), ("cro", "gift_wrap", r"gift[-_ ]?wrap"),
    ("cro", "personalisation_engraving", r"engrav"), ("cro", "appointments", r"book an appointment|appointment"),
    ("cro", "live_shopping", r"bambuser|firework\.tv|livescale"),
]


def _abs(url: str, base: str) -> str:
    return url if url.startswith("http") else (base + url if url.startswith("/") else url)


def homepage_signals(html: str, headers: dict, base: str) -> list[dict]:
    out: dict[tuple[str, str], dict] = {}

    def add(kind, key, value):
        out[(kind, key)] = {"kind": kind, "key": key, "value": value}

    low = html.lower()
    for kind, key, pat in RULES:
        ids = set()
        hit = False
        for m in re.finditer(pat, html, flags=re.I):
            hit = True
            for g in ("id", "id2"):
                if g in m.groupdict() and m.group(g):
                    ids.add(m.group(g))
            if len(ids) > 20:
                break
        if hit:
            add(kind, key, {"ids": sorted(ids)} if ids else True)

    # Shopify theme
    m = re.search(r"Shopify\.theme\s*=\s*(\{.*?\});", html)
    if m:
        try:
            t = json.loads(m.group(1))
            add("theme", "shopify_theme", {k: t.get(k) for k in ("name", "id", "schema_name", "schema_version", "theme_store_id", "role")})
        except ValueError:
            add("theme", "shopify_theme", {"raw": m.group(1)[:300]})
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I)
    if gen:
        add("theme", "generator", unescape(gen.group(1)))
    # Shopify app script hosts (apps leave their CDN host in script tags)
    # "product-personalizer-274" -> "product-personalizer": the number is the app's release, which changes often
    apps = sorted(set(re.sub(r"-\d+$", "", a)
                      for a in re.findall(r"cdn\.shopify\.com/extensions/[^/]+/([a-z0-9-]+)", html)))
    if apps:
        add("apps", "shopify_app_extensions", apps)
    hosts = sorted(set(h.lower() for h in re.findall(r'<script[^>]+src=["\'](?:https?:)?//([^/"\']+)', html, re.I)))
    if hosts:
        add("scripts", "third_party_hosts", hosts)

    # head meta, Open Graph, Twitter
    title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if title:
        add("meta", "title", unescape(title.group(1)).strip()[:300])
    for m in re.finditer(r'<meta\s+([^>]+)>', html, re.I):
        attrs = dict((k.lower(), unescape(v)) for k, v in re.findall(r'([a-zA-Z:_-]+)=["\']([^"\']*)["\']', m.group(1)))
        name = (attrs.get("property") or attrs.get("name") or "").lower()
        content = attrs.get("content")
        if not name or content is None:
            continue
        if name in ("description", "keywords", "robots", "theme-color", "viewport") or name.startswith(("og:", "twitter:", "al:", "fb:")):
            if not name.endswith(("image", "image:secure_url", "image:width", "image:height", "image:alt")):
                add("meta", name, content[:500])
        elif "verification" in name or name.endswith("verify") or name in ("google-site-verification", "facebook-domain-verification", "p:domain_verify", "msvalidate.01", "yandex-verification"):
            out_key = ("verification", name)
            prev = out.get(out_key, {"value": []})["value"]
            add("verification", name, sorted(set(prev + [content])))
    canon = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)', html, re.I)
    if canon:
        add("meta", "canonical", canon.group(1))
    hreflang = re.findall(r'<link[^>]+hreflang=["\']([^"\']+)["\'][^>]+href=["\']([^"\']+)', html, re.I)
    if hreflang:
        add("meta", "hreflang", {h: u for h, u in hreflang})
    manifest = re.search(r'<link[^>]+rel=["\']manifest["\'][^>]+href=["\']([^"\']+)', html, re.I)
    if manifest:
        add("meta", "web_manifest", _abs(manifest.group(1), base))

    # JSON-LD (types, and organisation details; no image fields)
    types, org = set(), {}
    for block in re.findall(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', html, re.I | re.S):
        try:
            data = json.loads(block.strip())
        except ValueError:
            continue
        stack = data if isinstance(data, list) else [data]
        while stack:
            d = stack.pop()
            if isinstance(d, dict):
                t = d.get("@type")
                for tt in (t if isinstance(t, list) else [t]):
                    if tt:
                        types.add(str(tt))
                if d.get("@type") in ("Organization", "OnlineStore", "Store", "JewelryStore", "LocalBusiness", "Corporation"):
                    for k in ("name", "legalName", "url", "telephone", "email", "sameAs", "address", "taxID", "vatID", "foundingDate", "contactPoint"):
                        if k in d:
                            org[k] = d[k]
                stack.extend(v for v in d.values() if isinstance(v, (dict, list)))
                if "@graph" in d and isinstance(d["@graph"], list):
                    stack.extend(d["@graph"])
            elif isinstance(d, list):
                stack.extend(d)
    if types:
        add("jsonld", "types", sorted(types))
    if org:
        add("jsonld", "organization", org)

    # links: social, app stores, ABN
    links = set(re.findall(r'href=["\']([^"\']+)["\']', html, re.I))
    socials = {}
    for net, pat in (("facebook", r"facebook\.com/(?!sharer|plugins|tr\b|dialog)"), ("instagram", r"instagram\.com/"),
                     ("tiktok", r"tiktok\.com/@"), ("youtube", r"youtube\.com/(?:c/|channel/|@|user/)"),
                     ("pinterest", r"pinterest\.(?:com|com\.au)/(?!pin/create)"), ("x", r"(?:twitter|x)\.com/(?!intent|share)"),
                     ("linkedin", r"linkedin\.com/(?:company|in)/"), ("threads", r"threads\.net/@")):
        found = sorted(u for u in links if re.search(pat, u, re.I))
        if found:
            socials[net] = found[:5]
    if socials:
        add("social", "profiles", socials)
    apps_links = {"ios": sorted(u for u in links if "apps.apple.com" in u)[:3],
                  "android": sorted(u for u in links if "play.google.com/store/apps" in u)[:3]}
    if apps_links["ios"] or apps_links["android"]:
        add("app", "store_links", apps_links)
    abn = re.search(r"\bA\.?B\.?N\.?[:\s]*((?:\d\s?){11})\b", unescape(re.sub(r"<[^>]+>", " ", html)))
    if abn:
        add("business", "abn_on_site", re.sub(r"\s", "", abn.group(1)))
    phone = re.search(r'href=["\']tel:([^"\']+)', html, re.I)
    if phone:
        add("business", "phone", phone.group(1).strip())

    # page text flags (sizes and counts left out: they change on every visit)
    add("page", "has_free_shipping_text", bool(re.search(r"free (?:standard )?(?:shipping|delivery)", low)))
    add("page", "has_afterpay_text", "afterpay" in low)
    return list(out.values())


def header_signals(headers: dict, cookies: list[str]) -> list[dict]:
    h = {k.lower(): v for k, v in headers.items()}
    out = []
    # cache-status, via and POP headers change per request, so they are not signals (they stay in the raw archive)
    for k in ("server", "x-powered-by", "x-shopify-stage", "x-shopid",
              "x-sorting-hat-shopid", "powered-by", "strict-transport-security", "x-frame-options",
              "x-content-type-options", "referrer-policy", "permissions-policy", "alt-svc", "content-encoding"):
        if k in h:
            out.append({"kind": "header", "key": k, "value": h[k][:500]})
    if "cf-ray" in h:
        out.append({"kind": "cdn", "key": "cloudflare", "value": True})
    if "x-served-by" in h and "cache" in h["x-served-by"]:
        out.append({"kind": "cdn", "key": "fastly", "value": True})
    csp = h.get("content-security-policy") or h.get("content-security-policy-report-only")
    if csp:
        hosts = sorted(set(re.findall(r"(?:https?://)?(\*?\.?[a-z0-9-]+(?:\.[a-z0-9-]+)+)", csp.lower())))
        out.append({"kind": "csp", "key": "allowed_hosts", "value": hosts[:400]})
    if cookies:
        out.append({"kind": "cookies", "key": "set_on_first_visit", "value": sorted(set(cookies))})
    return out


def dns_signals(domain: str) -> list[dict]:
    out = []
    bare = domain[4:] if domain.startswith("www.") else domain

    def q(name, typ):
        try:
            r = requests.get("https://dns.google/resolve", params={"name": name, "type": typ}, timeout=15)
            return sorted(set(a["data"].strip('"') for a in r.json().get("Answer", []) if a.get("data")))
        except Exception:
            return None

    for typ in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        v = q(bare, typ)
        if v is not None:
            out.append({"kind": "dns", "key": typ.lower(), "value": v})
            if typ == "MX":
                mx = " ".join(v).lower()
                for prov, pat in (("google", "google|googlemail"), ("microsoft", "outlook|protection\\.outlook"),
                                  ("zoho", "zoho"), ("proofpoint", "pphosted"), ("mimecast", "mimecast"),
                                  ("fastmail", "messagingengine"), ("ionos", "ionos|1and1")):
                    if re.search(pat, mx):
                        out.append({"kind": "email_host", "key": prov, "value": True})
            if typ == "TXT":
                spf = " ".join(t for t in v if t.lower().startswith("v=spf1"))
                for inc in re.findall(r"include:([^\s]+)", spf):
                    out.append({"kind": "spf_include", "key": inc.lower(), "value": True})
                for t in v:
                    m = re.match(r"([a-z0-9._-]+)(?:-site)?-verification[=:]", t.lower()) or re.match(r"([a-z0-9-]+)-domain-verification=", t.lower())
                    if m:
                        out.append({"kind": "dns_verification", "key": m.group(1), "value": True})
    for name, key in ((f"_dmarc.{bare}", "dmarc"), (f"www.{bare}", "www_cname")):
        v = q(name, "TXT" if key == "dmarc" else "CNAME")
        if v is not None:
            out.append({"kind": "dns", "key": key, "value": v})
    return out


def tls_signals(host: str) -> list[dict]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=15) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                c = s.getpeercert()
                proto = s.version()
        issuer = {k: v for part in c.get("issuer", ()) for k, v in part}
        sans = sorted(v for t, v in c.get("subjectAltName", ()) if t == "DNS")
        return [{"kind": "tls", "key": "issuer", "value": issuer.get("organizationName") or issuer.get("commonName")},
                {"kind": "tls", "key": "not_before", "value": c.get("notBefore")},
                {"kind": "tls", "key": "not_after", "value": c.get("notAfter")},
                {"kind": "tls", "key": "sans", "value": sans[:200]},
                {"kind": "tls", "key": "protocol", "value": proto}]
    except Exception as e:
        return [{"kind": "tls", "key": "error", "value": str(e)[:200]}]


def ct_subdomains(domain: str) -> list[dict] | None:
    bare = domain[4:] if domain.startswith("www.") else domain
    try:
        r = requests.get("https://crt.sh/", params={"q": f"%.{bare}", "output": "json"}, timeout=40)
        names = set()
        for row in r.json():
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lower()
                if n.endswith(bare) and "*" not in n and n != bare:
                    names.add(n)
        return [{"kind": "subdomain", "key": n, "value": True} for n in sorted(names)[:500]]
    except Exception:
        return None


def whois_text(domain: str) -> str | None:
    bare = domain[4:] if domain.startswith("www.") else domain
    server = "whois.auda.org.au" if bare.endswith(".au") else "whois.verisign-grs.com" if bare.endswith((".com", ".net")) else None
    if not server:
        return None
    try:
        with socket.create_connection((server, 43), timeout=15) as s:
            s.sendall((bare + "\r\n").encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        return data.decode("utf-8", "replace")
    except Exception:
        return None


def whois_signals(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        if ":" not in line or line.startswith(("%", ">>>", "NOTICE", "TERMS")):
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        k = k.lower()
        if v and k in ("registrar name", "registrar", "last modified", "updated date", "creation date", "registry expiry date",
                       "status", "domain status", "registrant", "registrant id", "eligibility type", "eligibility name",
                       "eligibility id", "registrant contact name", "name server"):
            out.append((k, v))
    merged: dict[str, list] = {}
    for k, v in out:
        merged.setdefault(k, []).append(v)
    return [{"kind": "whois", "key": k.replace(" ", "_"), "value": v[0] if len(v) == 1 else sorted(set(v))} for k, v in merged.items()]


def run(store) -> dict:
    """store: a shop_feeds.Store with robots already read. Writes every source; returns counts."""
    res = {}
    if store.allowed("/"):
        store.s.cookies.clear()
        r, ms = store.get("/")
        if r is not None and r.status_code == 200 and "html" in r.headers.get("Content-Type", ""):
            html = r.text
            archived = re.sub(r"<img\b[^>]*>|<source\b[^>]*>|<picture\b.*?</picture>", "", html, flags=re.I | re.S)
            store.save_raw("homepage_html", r, ms, archived.encode())
            cookies = [c.name for c in store.s.cookies]
            res["homepage"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "homepage_html",
                                                               "p_signals": homepage_signals(html, dict(r.headers), store.base),
                                                               "p_complete": True})
            res["headers"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "headers",
                                                              "p_signals": header_signals(dict(r.headers), cookies), "p_complete": True})
    host = store.base.split("//", 1)[1]
    res["dns"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "dns",
                                                  "p_signals": dns_signals(store.domain), "p_complete": True})
    res["tls"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "tls",
                                                  "p_signals": tls_signals(host), "p_complete": True})
    subs = ct_subdomains(store.domain)
    if subs is not None:
        res["ct"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "ct", "p_signals": subs,
                                                     "p_complete": True})
    w = whois_text(store.domain)
    if w:
        # drop the "last update of the database" stamp so the text only changes when the record does
        w = "\n".join(l for l in w.splitlines() if not re.search(r"last update of|>>>|query time", l, re.I))
        db._rpc("shop_ingest_file", {"p_fetch_id": store.fetch_id, "p_file": {
            "kind": "whois", "url": f"whois:{store.domain}", "http_status": None,
            "hash": __import__("hashlib").sha256(w.encode()).hexdigest(), "text": w[:50_000], "raw_id": None},
            "p_robots_rules": None})
        res["whois"] = db._rpc("shop_ingest_signals", {"p_fetch_id": store.fetch_id, "p_source": "whois",
                                                        "p_signals": whois_signals(w), "p_complete": True})
    return res
