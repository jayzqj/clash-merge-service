"""Export published Clash nodes as a local, Base64 share-link subscription.

Only standalone nodes with representable connection settings are exported.
In particular, dropping dialer-proxy would change the tested network path.
"""
from __future__ import annotations

import base64
import json
from urllib.parse import quote, urlencode


class UnsupportedNode(ValueError):
    """A credential-free reason why a node cannot be exported."""


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _quote(value) -> str:
    return quote(str(value), safe="")


def _transport(node: dict) -> dict:
    network = node.get("network") or "tcp"
    query = {"type": network}
    if network == "ws":
        opts = node.get("ws-opts") or {}
        headers = opts.get("headers") or {}
        if (set(opts) - {"path", "headers"}
                or any(key.lower() != "host" for key in headers)):
            raise UnsupportedNode("transport")
        query["path"] = opts.get("path") or "/"
        query["host"] = next(iter(headers.values()), "")
    elif network == "grpc":
        opts = node.get("grpc-opts") or {}
        if set(opts) - {"grpc-service-name"}:
            raise UnsupportedNode("transport")
        query["serviceName"] = opts.get("grpc-service-name", "")
    elif network != "tcp":
        raise UnsupportedNode("transport")
    return query


def _tls(node: dict, enabled: bool) -> dict:
    query = {"security": "tls" if enabled else "none"}
    reality = node.get("reality-opts")
    if reality:
        if not enabled or set(reality) - {"public-key", "short-id"}:
            raise UnsupportedNode("tls")
        query.update(security="reality", pbk=reality["public-key"],
                     sid=reality.get("short-id", ""))
    if enabled:
        query["sni"] = node.get("servername") or node.get("sni") or ""
        if node.get("alpn"):
            query["alpn"] = ",".join(node["alpn"])
        if node.get("client-fingerprint"):
            query["fp"] = node["client-fingerprint"]
        if "skip-cert-verify" in node:
            query["allowInsecure"] = "1" if node["skip-cert-verify"] else "0"
    return query


def share_link(node: dict) -> str:
    if node.get("dialer-proxy"):
        raise UnsupportedNode("chain")
    protocol = node.get("type")
    if protocol not in {"ss", "socks5", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls"}:
        raise UnsupportedNode("protocol")
    # These require settings that the selected share-link formats cannot carry.
    if any(node.get(key) for key in (
            "plugin", "smux", "packet-encoding", "ports", "port-range",
            "ip-version", "interface-name", "routing-mark", "tfo",
            "certificate", "private-key", "ech-opts")):
        raise UnsupportedNode("options")
    if node.get("fingerprint") and protocol != "hysteria2":
        raise UnsupportedNode("tls")
    if node.get("reality-opts") and protocol != "vless":
        raise UnsupportedNode("tls")
    server = str(node["server"])
    port = int(node["port"])
    if not server or not 1 <= port <= 65535:
        raise UnsupportedNode("invalid")
    if ":" in server and not server.startswith("["):
        server = f"[{server}]"
    address = f"{server}:{port}"
    name = str(node.get("name") or protocol)
    query = {}
    if protocol == "ss":
        credentials = f"{node['cipher']}:{node['password']}"
        # SIP002 requires plaintext, percent-encoded userinfo for SS2022.
        auth = (_quote(node["cipher"]) + ":" + _quote(node["password"])
                if str(node["cipher"]).startswith("2022-") else
                base64.urlsafe_b64encode(credentials.encode("utf-8")).decode("ascii").rstrip("="))
    elif protocol == "socks5":
        if node.get("tls"):
            raise UnsupportedNode("tls")
        protocol = "socks"
        auth = _quote(_b64(f"{node.get('username', '')}:{node.get('password', '')}"))
    elif protocol in {"vmess", "vless", "trojan"}:
        query.update(_transport(node))
        query.update(_tls(node, bool(node.get("tls")) or protocol == "trojan"))
        if protocol == "vmess":
            config = {
                "v": "2", "ps": name, "add": node["server"], "port": port,
                "id": node["uuid"], "aid": int(node.get("alterId") or 0),
                "scy": node.get("cipher") or "auto", "net": query["type"],
                "type": "none", "host": query.get("host", ""),
                "path": query.get("serviceName", query.get("path", "")),
                "tls": "tls" if node.get("tls") else "", "sni": query.get("sni", ""),
                "alpn": query.get("alpn", ""), "fp": query.get("fp", ""),
                "insecure": query.get("allowInsecure", "0"),
            }
            return "vmess://" + _b64(json.dumps(config, ensure_ascii=False, separators=(",", ":")))
        auth = _quote(node["uuid"] if protocol == "vless" else node["password"])
        if protocol == "vless":
            if node.get("encryption") not in (None, "", "none"):
                raise UnsupportedNode("options")
            query["encryption"] = "none"
            if node.get("flow"):
                query["flow"] = node["flow"]
    else:
        query.update(_tls(node, True))
        auth = _quote(node["password"])
        insecure = query.pop("allowInsecure", None)
        if insecure is not None:
            query["allow_insecure" if protocol == "tuic" else "insecure"] = insecure
        if protocol == "hysteria2":
            for source, target in (("obfs", "obfs"), ("obfs-password", "obfs-password"),
                                   ("fingerprint", "pinSHA256")):
                if node.get(source):
                    query[target] = node[source]
        elif protocol == "tuic":
            if (node.get("token") or node.get("disable-sni")
                    or node.get("reduce-rtt") or node.get("udp-relay-mode") not in (None, "native")):
                raise UnsupportedNode("options")
            auth = _quote(node["uuid"]) + ":" + auth
            if node.get("congestion-controller") or node.get("congestion-control"):
                query["congestion_control"] = node.get("congestion-controller") or node["congestion-control"]
    suffix = "?" + urlencode(query, quote_via=quote) if query else ""
    return f"{protocol}://{auth}@{address}{suffix}#{_quote(name)}"


def export_subscription(doc: dict) -> tuple[str, int, dict[str, int]]:
    """Return encoded links, exported count and skipped counts by safe reason."""
    links = []
    skipped: dict[str, int] = {}
    for node in doc.get("proxies") or []:
        try:
            links.append(share_link(node))
        except (UnsupportedNode, KeyError, ValueError, TypeError, AttributeError) as exc:
            reason = str(exc) if isinstance(exc, UnsupportedNode) else "invalid"
            skipped[reason] = skipped.get(reason, 0) + 1
    return _b64("\n".join(links)), len(links), skipped
