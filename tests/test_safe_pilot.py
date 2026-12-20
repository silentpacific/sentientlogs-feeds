"""Offline fixture tests: no HTTP, database, credentials or live writes."""
import unittest
from unittest.mock import patch
from ledger_scanner.shop_feeds import Store, strip_product, INGEST_BATCH


def product(n):
    return {"id": n, "title": f"Product {n}", "tags": ["ignore"], "body_html": "ignore",
            "images": ["ignore"], "variants": [{"id": n, "price": "199.00", "available": True}]}


class ScannerTests(unittest.TestCase):
    def fixture(self, pages, expected=100, collections_expected=0, collections=None):
        calls = []
        def rpc(name, params):
            calls.append((name, params))
            if name == "shop_start_fetch":
                return {"fetch_id": 123}
            if name == "shop_tracked_collections":
                return []
            return {}
        store = Store(1, {"domain_id": 2, "domain": "example.invalid"})
        def fake_json(kind, *args, **kwargs):
            if kind == "meta":
                return {"published_products_count": expected, "published_collections_count": collections_expected}, None
            if kind == "collections":
                return {"collections": collections or []}, None
            raise AssertionError(kind)
        with patch("ledger_scanner.shop_feeds.db._rpc", side_effect=rpc), \
             patch.object(store, "robots"), patch.object(store, "json_get", side_effect=fake_json), \
             patch.object(store, "products_page", side_effect=pages):
            result = store.run()
        return result, calls

    def test_exact_complete_and_small_batches(self):
        result, calls = self.fixture([([product(n) for n in range(100)], None)])
        self.assertEqual(result["status"], "complete")
        self.assertTrue(result["products_proven_complete"])
        batches = [p["p_products"] for name, p in calls if name == "shop_ingest_products"]
        self.assertEqual(sum(map(len, batches)), 100)
        self.assertLessEqual(max(map(len, batches)), INGEST_BATCH)

    def test_partial_count_not_complete(self):
        result, _ = self.fixture([([product(n) for n in range(99)], None)])
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["products_proven_complete"])

    def test_duplicate_products_not_complete(self):
        result, _ = self.fixture([([product(1)]*100, None)])
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["products_proven_complete"])

    def test_exact_multiple_requires_terminal_page(self):
        result, _ = self.fixture([([product(n) for n in range(250)], None), ([], None)], expected=250)
        self.assertEqual(result["status"], "complete")
        result, _ = self.fixture([([product(n) for n in range(250)], None), (None, "network")], expected=250)
        self.assertEqual(result["status"], "partial")

    def test_collection_count_mismatch_is_partial(self):
        result, _ = self.fixture([([product(n) for n in range(100)], None)], collections_expected=1)
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["collections_proven_complete"])

    def test_large_store_skips_products(self):
        result, calls = self.fixture([], expected=5001)
        self.assertEqual(result["status"], "partial")
        self.assertFalse(any(n == "shop_ingest_products" for n, _ in calls))

    def test_minimal_fields(self):
        result = strip_product(product(1))
        for field in ("tags", "body_html", "images"):
            self.assertNotIn(field, result)
        self.assertEqual(result["variants"][0]["price"], "199.00")

    def test_missing_variant_availability_fails(self):
        p = product(1)
        del p["variants"][0]["available"]
        with self.assertRaises(ValueError):
            strip_product(p)

    def test_denied_start_has_no_fetch(self):
        store = Store(1, {"domain_id": 2, "domain": "example.invalid"})
        with patch("ledger_scanner.shop_feeds.db._rpc", return_value={"skipped": True, "reason": "budget"}) as rpc:
            result = store.run()
            self.assertEqual(result["status"], "skipped")
            self.assertEqual(rpc.call_count, 1)


if __name__ == "__main__":
    unittest.main()
