"""Final node names are unique and never take a group / built-in name."""
import asyncio
import unittest

from app.fetcher import FetchError
from app.merge import merge_proxies, prefix_purity_names, dedup_key, unique_name
from app.names import normalize_name, parse_cf_score, parse_score, strip_score_prefix
from app.output_names import append_ipv4_names
from app.converter import exclude_match_name


def node(name, server, port=443):
    return {"name": name, "type": "ss", "server": server, "port": port,
            "cipher": "aes-128-gcm", "password": "test"}


class UniqueNameTests(unittest.TestCase):
    def test_unique_name(self):
        self.assertEqual(unique_name("HK", set()), "HK")
        self.assertEqual(unique_name("HK", {"HK"}), "HK (2)")
        self.assertEqual(unique_name("HK", {"HK", "HK (2)"}), "HK (3)")

    def test_merge_does_not_collide_with_literal_suffix(self):
        merged, stats = merge_proxies([
            ("a", [node("HK", "1.1.1.1"), node("HK", "1.1.1.2")]),
            ("b", [node("HK (2)", "1.1.1.3"), node("HK", "1.1.1.4")])])
        names = [p["name"] for p in merged]
        self.assertEqual(len(set(names)), 4, names)
        self.assertEqual(names[:2], ["HK", "HK (2)"])
        self.assertEqual(stats["renamed"], 3)

    def test_prefix_same_score_and_literal_suffix(self):
        ps = [node("X", "2.2.2.1"), node("X", "2.2.2.2"), node("X (2)", "2.2.2.3")]
        purity = {dedup_key(p): {"score": 5} for p in ps}
        out, _ = prefix_purity_names(ps, purity)
        names = [p["name"] for p in out]
        self.assertEqual(len(set(names)), 3, names)
        self.assertEqual(names[0], "5% X")

    def test_cf_score_precedes_purity_and_keeps_purity_parseable(self):
        ps = [node("🇺🇸 美国 X", "2.2.2.1"), node("unmeasured", "2.2.2.2")]
        purity = {
            dedup_key(ps[0]): {"score": 35, "cf_score": 84},
            dedup_key(ps[1]): {"score": None, "cf_score": 9},
        }

        out, _ = prefix_purity_names(ps, purity)

        # Stage 1: CF/IG prefixes are retired from prefix_purity_names; only fraudScore is emitted.
        self.assertEqual(out[0]["name"], "35% 🇺🇸 美国 X")
        self.assertEqual(parse_score(out[0]["name"]), 35)
        self.assertEqual(strip_score_prefix(out[0]["name"]), "🇺🇸 美国 X")
        self.assertEqual(exclude_match_name(out[0]["name"]), "🇺🇸 美国 X")
        self.assertEqual(out[1]["name"], "unmeasured")
        self.assertIsNone(parse_score(out[1]["name"]))

    def test_ig_prefix_round_trips_even_when_other_scores_are_missing(self):
        sample = node("🇯🇵 日本 A", "2.2.2.1")
        for cf, ig, purity, expected in (
            (89, 94, 84, "84%"), (None, 99, 0, "0%"),
            (0, 1, None, None), (None, 45, None, None),
            (84, None, 35, "35%"), (84, False, 35, "35%"),
        ):
            with self.subTest(expected=expected):
                records = {dedup_key(sample): {"cf_score": cf, "ig_score": ig, "score": purity}}
                named, _ = prefix_purity_names([sample], records)
                display = named[0]["name"]
                want = f"{expected} {sample['name']}" if expected else sample["name"]
                self.assertEqual(display, want)
                self.assertEqual(parse_score(display), purity)
                self.assertEqual(normalize_name(display), sample["name"])
                self.assertEqual(exclude_match_name(display), sample["name"])


    def test_legacy_prefix(self):
        name = "89-IG94-84% 🇰🇷 韩国"
        self.assertEqual(parse_score(name), 84)
        self.assertEqual(parse_cf_score(name), 89)
        self.assertEqual(strip_score_prefix(name), "🇰🇷 韩国")


class Ipv4NameTests(unittest.TestCase):
    def run_doc(self, doc):
        return asyncio.run(append_ipv4_names(doc, {}))

    def test_group_and_builtin_names_are_not_taken(self):
        doc = {
            "proxies": [node("A", "2001:db8::1"), node("DIRECT", "2001:db8::2"),
                        node("HK", "3.3.3.3")],
            "proxy-groups": [{"name": "A", "type": "select", "proxies": ["DIRECT"]},
                             {"name": "G", "type": "select", "proxies": ["A", "DIRECT", "HK"]}]}
        stats = self.run_doc(doc)
        names = [p["name"] for p in doc["proxies"]]
        self.assertEqual(names, ["A (2)", "DIRECT (2)", "HK 3.3.3.3"])
        self.assertEqual(doc["proxy-groups"][1]["proxies"], ["A", "DIRECT", "HK 3.3.3.3"])
        self.assertEqual(doc["proxy-groups"][0]["proxies"], ["DIRECT"])
        self.assertEqual(stats["name_conflicts_renamed"], 2)

    def test_front_marker_keeps_both_scores_parseable_after_ipv4_suffix(self):
        front = node("84-35% 🇺🇸 美国 前置", "1.1.1.1")
        backend = node("🇯🇵 日本 静态1", "2.2.2.2")
        backend["dialer-proxy"] = front["name"]
        doc = {"proxies": [front, backend], "proxy-groups": []}

        self.run_doc(doc)

        name = doc["proxies"][0]["name"]
        self.assertIn("84-35% 【本轮前置-1】", name)
        self.assertEqual(parse_cf_score(name), 84)
        self.assertEqual(parse_score(name), 35)

    def test_ig_front_preserves_group_and_dialer_references(self):
        front = node("84-IG47-5% 前置", "1.1.1.1")
        backend = node("静态1", "2.2.2.2")
        backend["dialer-proxy"] = front["name"]
        group = {"name": "test", "proxies": [front["name"]]}
        self.run_doc({"proxies": [front, backend], "proxy-groups": [group]})
        self.assertEqual(front["name"], "84-IG47-5% 【本轮前置-1】 前置 1.1.1.1")
        self.assertEqual(backend["dialer-proxy"], front["name"])
        self.assertEqual(group["proxies"], [front["name"]])
        self.assertEqual(parse_score(front["name"]), 5)

    def test_same_base_with_and_without_ip_stay_unique(self):
        doc = {"proxies": [node("JP", "4.4.4.4"), node("JP 4.4.4.4", "4.4.4.4", 8443),
                           node("JP", "2001:db8::3")],
               "proxy-groups": []}
        with self.assertRaises(FetchError):
            self.run_doc(doc)  # "JP" twice: earlier steps must have made it unique
        doc["proxies"][2]["name"] = "JP (2)"
        self.run_doc(doc)
        names = [p["name"] for p in doc["proxies"]]
        self.assertEqual(len(set(names)), 3, names)

    def test_duplicate_input_names_fail_loudly(self):
        doc = {"proxies": [node("Z", "5.5.5.5"), node("Z", "5.5.5.6")],
               "proxy-groups": [{"name": "G", "type": "select", "proxies": ["Z"]}]}
        with self.assertRaises(FetchError) as caught:
            self.run_doc(doc)
        self.assertEqual(caught.exception.step, "names")


if __name__ == "__main__":
    unittest.main()
