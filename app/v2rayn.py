"""Export published Clash nodes as a local, Base64 share-link subscription.

Only standalone nodes with representable connection settings are exported.
In particular, dropping dialer-proxy would change the tested network path.
"""
from __future__ import annotations

import base64
import json
from urllib.parse import quote, urlencode

from app.node_links import LinkImportError, hysteria2_ports, ss_plugin_options


class UnsupportedNode(ValueError):
    """A credential-free reason why a node cannot be exported."""


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _quote(value) -> str:
    return quote(str(value), safe="")


def _ss_plugin(node):
    plugin = node.get("plugin")
    try:
        opts = ss_plugin_options(plugin, node.get("plugin-opts"))
    except LinkImportError:
        raise UnsupportedNode("options") from None
    if plugin == "obfs":
        parts = ["obfs-local", "obfs=" + opts["mode"]]
        if "host" in opts:
            parts.append("obfs-host=" + opts["host"])
    else:
        parts = ["v2ray-plugin", "mode=websocket"]
        if opts.get("tls"):
            parts.append("tls")
        for key in ("host", "path"):
            if key in opts:
                parts.append(key + "=" + opts[key])
    return ";".join(parts)


def _transport(node: dict) -> dict:
    network = node.get("network") or "tcp"
    query = {"type": network}
    if network == "ws":
        opts = node.get("ws-opts") or {}
        headers = opts.get("headers") or {}
        if (not isinstance(headers, dict) or len(headers) > 1
                or any(not isinstance(value, str) for value in headers.values())
                or not isinstance(opts.get("path", ""), str)
                or type(opts.get("v2ray-http-upgrade", False)) is not bool
                or set(opts) - {"path", "headers", "v2ray-http-upgrade"}
                or any(key.lower() != "host" for key in headers)):
            raise UnsupportedNode("transport")
        if opts.get("v2ray-http-upgrade"):
            query["type"] = "httpupgrade"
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
    smux = node.get("smux")
    if smux is True or (isinstance(smux, dict) and bool(smux.get("enabled"))):
        raise UnsupportedNode("options")
    if any(node.get(key) for key in (
            "interface-name", "routing-mark",
            "certificate", "private-key", "ech-opts")):
        raise UnsupportedNode("options")
    if (node.get("plugin") or node.get("plugin-opts")) and protocol != "ss":
        raise UnsupportedNode("options")
    if any(key in node for key in ("ports", "port-range")) and protocol != "hysteria2":
        raise UnsupportedNode("options")
    if any(node.get(key) for key in ("hop-interval", "hop-interval-max", "hop-interval-min")):
        raise UnsupportedNode("options")
    try:
        mport = hysteria2_ports(node)
    except LinkImportError:
        raise UnsupportedNode("invalid") from None
    if "skip-cert-verify" in node and type(node["skip-cert-verify"]) is not bool:
        raise UnsupportedNode("tls")
    if node.get("fingerprint") and protocol != "hysteria2":
        raise UnsupportedNode("tls")
    if node.get("reality-opts") and protocol != "vless":
        raise UnsupportedNode("tls")
    server = str(node["server"])
    if not server:
        raise UnsupportedNode("invalid")
    raw_port = node.get("port")
    if raw_port is None and protocol == "hysteria2" and mport:
        port = None
    else:
        if isinstance(raw_port, str) and len(raw_port) <= 5 and raw_port.isascii() and raw_port.isdigit():
            raw_port = int(raw_port)
        if type(raw_port) is not int:
            raise UnsupportedNode("invalid")
        port = raw_port
        if not 1 <= port <= 65535:
            raise UnsupportedNode("invalid")
    if ":" in server and not server.startswith("["):
        server = f"[{server}]"
    address = f"{server}:{port}" if port is not None else server
    name = str(node.get("name") or protocol)
    query = {}
    if protocol == "ss":
        if any(key in node for key in ("skip-cert-verify", "servername", "sni", "alpn", "client-fingerprint")) or node.get("tls"):
            raise UnsupportedNode("tls")
        if node.get("plugin") or node.get("plugin-opts"):
            query["plugin"] = _ss_plugin(node)
            address += "/"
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
            if mport:
                query["mport"] = mport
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
