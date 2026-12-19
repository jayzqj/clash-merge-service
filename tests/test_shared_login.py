from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app import web


def test_shared_login():
    origin = "https://xiuyuan.9527653.xyz"
    client = TestClient(web.app, base_url=origin, follow_redirects=False)
    with patch.object(web.runtime, "public_base", return_value=origin), \
            patch.object(web.runtime, "desktop_mode", return_value=False), \
            patch.object(web.httpx, "post") as post, \
            patch.object(web, "_subscription_api_token", return_value="private"):
        assert client.get("/admin").headers["location"] == web.CHECKIN + "/login?site=clash"
        assert client.get("/api/status").status_code == 401
        ticket = "a" * 43
        assert client.post("/api/sso", content=ticket, headers={"Origin": "https://bad.example"}).status_code == 403
        post.assert_not_called()
        post.return_value = httpx.Response(200, json={"session": "b" * 43}, request=httpx.Request("POST", origin))
        response = client.post("/api/sso", content=ticket, headers={"Origin": web.CHECKIN})
        assert response.status_code == 204
        assert response.headers["access-control-allow-origin"] == web.CHECKIN
        assert "HttpOnly" in response.headers["set-cookie"] and "Secure" in response.headers["set-cookie"]
        post.return_value = httpx.Response(200, json={"username": "admin"}, request=httpx.Request("POST", origin))
        assert client.get("/admin").status_code == 200
        assert web.SUBSCRIPTION_API_COOKIE not in client.cookies
        assert client.post("/api/logout").status_code == 403
        post.return_value = httpx.Response(200, json={"logout": "proof"}, request=httpx.Request("POST", origin))
        assert client.post("/api/logout", headers={"X-Requested-With": "XMLHttpRequest"}).is_success
        assert web.SSO_COOKIE not in client.cookies
        assert client.get("/admin").status_code == 303
