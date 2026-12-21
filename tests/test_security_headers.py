"""Security review S3 + ADR 0098: Scheme B multi-file /admin static serving and strict CSP."""
import copy
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import pipeline, web
from app.config import Config, DEFAULTS


class SecurityHeaderTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.admin_dir = root / "admin"
        self.assets_dir = self.admin_dir / "assets"
        self.assets_dir.mkdir(parents=True)
        self.index_file = self.admin_dir / "index.html"
        self.index_file.write_text(
            '<!doctype html><html><head><link rel="stylesheet" href="/admin/assets/app-abc.css"></head>'
            '<body><div id="app"></div><script type="module" src="/admin/assets/app-abc.js"></script></body></html>',
            encoding="utf-8",
        )
        (self.assets_dir / "app-abc.js").write_text("console.log('ok');", encoding="utf-8")
        (self.assets_dir / "app-abc.css").write_text("body { margin: 0; }", encoding="utf-8")
        self.stack.enter_context(patch.object(web, "_ADMIN_DIR", self.admin_dir))
        self.stack.enter_context(patch.object(web, "_ADMIN_INDEX", self.index_file))
        self.stack.enter_context(patch.object(web, "_ADMIN_ASSETS", self.assets_dir))

        data = copy.deepcopy(DEFAULTS)
        data.update(notify_enabled=False)
        cfg = Config(data=data, path=root / "config.json")
        self.stack.enter_context(patch.object(web, "CFG", cfg))
        self.stack.enter_context(patch.object(web, "STATE", pipeline.ServiceState()))
        self.stack.enter_context(patch.object(web, "_admin_password", "preview"))
        self.client = TestClient(web.app)
        self.addCleanup(self.client.close)
        self.client.auth = (web.ADMIN_USER, "preview")
        self.client.headers["X-Requested-With"] = "XMLHttpRequest"

    def test_admin_page_strict_csp_no_store_no_inline(self):
        for route in ("/admin", "/admin/"):
            with self.subTest(route=route):
                resp = self.client.get(route)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers["cache-control"], "no-store")
                csp = resp.headers["content-security-policy"]
                self.assertIn("default-src 'none'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertIn("style-src 'self'", csp)
                self.assertNotIn("unsafe-inline", csp)
                self.assertNotIn("nonce-", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertEqual(resp.headers["x-frame-options"], "DENY")
                self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
                self.assertNotIn("<script>", resp.text)
                self.assertNotIn("<style", resp.text)

    def test_admin_assets_auth_immutable_cache_and_traversal_block(self):
        anon = TestClient(web.app)
        try:
            self.assertEqual(anon.get("/admin/assets/app-abc.js").status_code, 401)
        finally:
            anon.close()

        ok = self.client.get("/admin/assets/app-abc.js")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.headers["cache-control"], "private, max-age=31536000, immutable")
        self.assertIn("script-src 'self'", ok.headers["content-security-policy"])

        for bad_path in ("../index.html", "..%2Findex.html", "missing.js", "sub/../../config.json"):
            with self.subTest(bad_path=bad_path):
                self.assertEqual(self.client.get(f"/admin/assets/{bad_path}").status_code, 404)

    def test_desktop_routes_removed(self):
        self.assertEqual(self.client.get("/desktop/open?token=abc").status_code, 404)
        self.assertEqual(self.client.put("/api/desktop/autorun", json={"enabled": True}).status_code, 404)
        self.assertEqual(self.client.post("/api/desktop/exit").status_code, 404)

    def test_api_has_headers_and_no_store(self):
        resp = self.client.get("/api/status")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["cache-control"], "no-store")
        self.assertEqual(resp.headers["x-frame-options"], "DENY")
        self.assertIn("content-security-policy", resp.headers)

    def test_headers_present_even_on_401(self):
        bad = TestClient(web.app)
        bad.headers["X-Requested-With"] = "XMLHttpRequest"
        resp = bad.get("/api/status")
        self.assertEqual(resp.status_code, 401)
        self.assertIn("content-security-policy", resp.headers)
        self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
        bad.close()


if __name__ == "__main__":
    unittest.main()
