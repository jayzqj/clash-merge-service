"""The IG demo reports a per-request Bot Score, without an IP in the response."""
import unittest
from unittest.mock import Mock, patch

from curl_cffi import CurlInfo
from curl_cffi.requests.exceptions import SSLError, Timeout

from app.config import Config
from app.ig import IGRiskClient
from app.ippure import CHROME_HEADERS, CloudflareIPMismatch
from app.purity import MihomoChecker
from app.purity_diagnostics import ScoreRequestError


class IGTests(unittest.TestCase):
    def setUp(self):
        sessions = patch("app.ig.requests.Session")
        self.make_session = sessions.start()
        self.addCleanup(sessions.stop)
        self.session = self.make_session.return_value.__enter__.return_value
        self.trace = Mock(status_code=200, headers={}, text="h=demo\nip=2001:db8::1\n",
                          infos={CurlInfo.CONN_ID: 0})
        self.bot = Mock(status_code=200, headers={}, text="{}", infos={CurlInfo.CONN_ID: 0})
        self.bot.json.return_value = {"score": 53}
        self.session.get.side_effect = [self.trace, self.bot]
        self.proxy = "http://127.0.0.1:17890"

    def test_score_uses_selected_proxy_and_normalized_exit(self):
        result = IGRiskClient().check(self.proxy, "2001:db8:0::1")
        self.assertEqual(result["ig_score"], 47)
        self.assertEqual(result["ig_exit_ip"], "2001:db8::1")
        options = self.make_session.call_args.kwargs
        self.assertEqual(options["proxy"], self.proxy)
        self.assertFalse(options["trust_env"])
        self.assertFalse(options["allow_redirects"])
        self.assertFalse(options["default_headers"])
        self.assertEqual(options["headers"], CHROME_HEADERS)
        self.assertEqual([request.args[0] for request in self.session.get.call_args_list], [
            "https://demo-api.cloudflare-integrity.com/cdn-cgi/trace",
            "https://demo-api.cloudflare-integrity.com/api/bot",
        ])

    def test_wrong_exit_skips_score_request(self):
        with self.assertRaises(ScoreRequestError) as caught:
            IGRiskClient().check(self.proxy, "2001:db8::2")
        self.assertIsInstance(caught.exception.__cause__, CloudflareIPMismatch)
        self.session.get.assert_called_once()

    def test_reconnected_score_is_discarded(self):
        self.bot.infos = {CurlInfo.CONN_ID: 1}
        with self.assertRaises(ValueError):
            IGRiskClient().check(self.proxy)

    def test_invalid_or_unscored_results_are_not_risk_scores(self):
        for score in (None, 0, 100, True, "12", 1.5):
            with self.subTest(score=score):
                self.session.get.side_effect = [self.trace, self.bot]
                self.bot.json.return_value = {"score": score}
                with self.assertRaises(ValueError):
                    IGRiskClient().check(self.proxy)

    @unittest.skip("IG Bot Score retired from MihomoChecker main flow in Stage 1")
    @patch("app.ig.IG_MIN_INTERVAL", 0)
    def test_rate_limit_applies_to_confirmed_exit_and_not_other_nodes(self):
        checker = MihomoChecker(Config())
        checker._select = Mock()
        checker._check_ippure = Mock(return_value={})
        self.bot.status_code = 429
        self.bot.text = "rate limited"
        self.bot.headers = {"Retry-After": "90"}
        self.bot.raise_for_status.side_effect = RuntimeError("rate limited")
        result = checker.check_cloudflare({"name": "JP"})
        failure, = result["ig_score_failures"]
        self.assertEqual((failure["exit_ip"], failure["stage"], failure["wait_seconds"]),
                         ("2001:db8::1", "请求 IG 评分", 90))
        self.assertEqual(failure["response"], "rate limited")
        blocked = checker.check_cloudflare({"name": "JP2"}, "2001:db8::1")
        self.assertEqual(blocked["ig_score_cooldown"]["reason"], "出口等待重试")
        self.make_session.assert_called_once()
        self.trace.text = "ip=2001:db8::2"
        self.bot.status_code = 200
        self.session.get.side_effect = [self.trace, self.bot]
        self.assertEqual(checker.check_cloudflare({"name": "US"}, "2001:db8::2")["ig_score"], 47)


@unittest.skip("CF/IG checks retired from MihomoChecker main flow in Stage 1")
class IndependentChecksTests(unittest.TestCase):
    def setUp(self):
        self.checker = MihomoChecker(Config())
        self.checker._select = Mock()
        self.checker.cf_client = Mock()
        self.checker.cf_client.check.return_value = {
            "cf_measured": True, "cf_score": 84, "cf_exit_ip": "203.0.113.8"}
        self.checker.ig_client.check = Mock(return_value={"ig_measured": True, "ig_score": 47})
        self.node = {"name": "Japan"}

    def test_ig_checks_the_ippure_exit_when_purity_missing(self):
        self.checker.ig_client.check.side_effect = CloudflareIPMismatch()
        result = self.checker.check_cloudflare(self.node)
        self.checker.ig_client.check.assert_called_once_with(
            f"http://127.0.0.1:{self.checker.mixed_port}", "203.0.113.8")
        self.assertTrue(result["ig_ip_mismatch"])
        self.assertNotIn("ig_score", result)
        self.assertEqual(result["cf_score"], 84)

    def test_repeated_transport_errors_do_not_pause_either_metric(self):
        self.checker.cf_client.check.side_effect = SSLError("TLS")
        self.checker.ig_client.check.side_effect = Timeout("timeout")
        for index in range(4):
            result = self.checker.check_cloudflare(self.node, f"203.0.113.{index}")
            for metric in ("cf", "ig"):
                self.assertEqual(result[metric + "_score_failures"][0]["source"], "评分链路（未定位）")
        self.checker.cf_client.check.side_effect = None
        self.checker.ig_client.check.side_effect = None
        result = self.checker.check_cloudflare(self.node, "203.0.113.8")
        self.assertEqual(self.checker._select.call_count, 5)
        self.assertEqual(result["cf_score"], 84)
        self.assertEqual(result["ig_score"], 47)

    def test_ig_and_master_switches(self):
        self.checker.cfg.data["cloudflare_ig_enabled"] = False
        self.assertEqual(self.checker.check_cloudflare(self.node)["cf_score"], 84)
        self.checker.cfg.data.update(cloudflare_enabled=False, cloudflare_ig_enabled=True)
        self.assertIsNone(self.checker.check_cloudflare(self.node)["cf_score"])
        self.checker.cf_client.check.assert_called_once()
        self.checker.ig_client.check.assert_not_called()
