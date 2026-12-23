"""Local share-link import. Never sends node credentials to a converter."""
import base64
import json
import re
import copy
import textwrap
import yaml
from urllib.parse import unquote, urlsplit, parse_qsl

PROTOCOLS = {"ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria",
             "hysteria2", "wireguard", "tuic", "ssh", "mieru", "anytls", "direct", "dns", "reject"}
ALIASES = {"hy2": "hysteria2", "hy": "hysteria", "wg": "wireguard", "socks": "socks5", "socks5h": "socks5",
           "http-proxy": "http", "https-proxy": "https"}
SCHEMES = PROTOCOLS | set(ALIASES) | {"https"}
MAX_SOURCE_LENGTH = 1024 * 1024
MAX_SOURCE_NODES = 5000
MAX_SUBSCRIPTION_URL_LENGTH = 2048


class LinkImportError(ValueError):
    """Safe parser explanation; must never contain URI values or credentials."""


def _hostname(value):
    # Some copied Markdown exports escape dots. Only fix hostname fields,
    # never passwords, paths or arbitrary YAML/JSON values.
    return value.replace(r"\.", ".") if isinstance(value, str) else value


def _skip_certificate(q):
    values = []
    for key in ('insecure', 'allowInsecure', 'allow_insecure', 'skip-cert-verify'):
        if key not in q:
            continue
        value = str(q[key]).lower()
        if value not in ('0', '1', 'true', 'false'):
            raise LinkImportError('跳过证书验证参数必须是 0/1 或 true/false')
        values.append(value in ('1', 'true'))
    if len(set(values)) > 1:
        raise LinkImportError('跳过证书验证参数互相冲突，请统一 insecure / allowInsecure / allow_insecure 的值')
    return values[0] if values else None


def decode64(value):
    value = value.strip()
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")


def normalize_links(value):
    value = re.sub(r'^(?:\s|\ufeff|&#(?:x20|32|xa0|160);|&nbsp;)+', '', value, flags=re.I)
    return value.strip().replace(r"\://", "://")


def is_node_source(value):
    value = normalize_links(value)
    return '|' in value or not re.fullmatch(r"https?://\S+", value, re.I) or ("@" in value and "#" in value)


def parse_clash_nodes(value):
    """Lossless import for every core protocol, including future protocol fields."""
    data = _load_document(value)
    nodes = data.get("proxies", [data]) if isinstance(data, dict) else data
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("请输入节点分享链接或 Clash YAML/JSON 节点配置")
    result = []
    for index, raw in enumerate(nodes, 1):
        result.append(_clash_node(raw, index))
    return result


def _load_document(value):
    # JSON surrogate pairs (e.g. country flags) must be decoded as Unicode;
    # treating JSON as YAML leaves those pairs as invalid UTF-8 surrogates.
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return yaml.safe_load(value)


def normalize_mport(value):
    if isinstance(value, (list, tuple)):
        value = ",".join(str(part).strip() for part in value)
    if not isinstance(value, str):
        raise LinkImportError("mport 端口跳跃格式无效")
    raw = value.strip()
    for part in raw.split(","):
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", part):
            raise LinkImportError("mport 端口跳跃格式无效")
        start, _, end = part.partition("-")
        if not 1 <= int(start) <= int(end or start) <= 65535:
            raise LinkImportError("mport 端口范围无效")
    return raw


def hysteria2_ports(node):
    values = {normalize_mport(node[key]) for key in ("ports", "port-range") if key in node}
    if len(values) > 1:
        raise LinkImportError("ports 与 port-range 冲突")
    return next(iter(values), None)


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise LinkImportError("节点参数重复")
        fields[key] = value
    return fields


def ss_plugin_options(plugin, opts):
    if not isinstance(opts, dict):
        raise LinkImportError("SS 插件参数无效")
    if plugin == "obfs":
        valid = set(opts) <= {"mode", "host"} and opts.get("mode") in ("http", "tls")
    elif plugin == "v2ray-plugin":
        valid = (set(opts) <= {"mode", "host", "path", "tls"}
                 and opts.get("mode", "websocket") == "websocket"
                 and type(opts.get("tls", False)) is bool)
    else:
        valid = False
    for key in ("host", "path"):
        if key in opts and (not isinstance(opts[key], str) or not opts[key]
                            or re.search(r"[;\\\x00-\x1f]", opts[key])):
            valid = False
    if not valid:
        raise LinkImportError("无法无损转换 SS 插件参数，请使用 Clash YAML/JSON")
    return opts


def _parse_plugin(value):
    plugin, *parts = value.split(";")
    if plugin in ("obfs-local", "simple-obfs"):
        plugin = "obfs"
    fields = []
    for part in parts:
        key, sep, option = part.partition("=")
        if plugin == "obfs":
            key = {"obfs": "mode", "obfs-host": "host"}.get(key, key)
        fields.append((key, option if sep else True))
    opts = _unique_fields(fields)
    if plugin == "v2ray-plugin":
        opts.setdefault("mode", "websocket")
    return plugin, ss_plugin_options(plugin, opts)


def _clash_node(raw, index):
    if not isinstance(raw, dict) or not isinstance(raw.get("type"), str) or not raw["type"].strip():
        raise ValueError(f"第 {index} 个节点缺少协议 type")
    node = copy.deepcopy(raw)
    if not node.get("name"):
        node["name"] = f"{node['type']}-{index}"
    if not isinstance(node["name"], str):
        raise ValueError(f"第 {index} 个节点名称必须是文本")
    special = node['type'] in ('direct', 'dns', 'reject')
    peers = node['type'] == 'wireguard' and node.get('peers')
    if not special and not peers:
        if not isinstance(node.get('server'), str) or not node['server'].strip():
            raise ValueError(f"第 {index} 个节点缺少 server")
        if node['type'] == 'hysteria2':
            ports = hysteria2_ports(node)
            if ports:
                node.pop("port-range", None)
                node["ports"] = ports
        port = node.get('port')
        if port is not None:
            if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
                port = node['port'] = int(port)
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError(f"第 {index} 个节点端口必须是 1–65535 的整数")
        elif node["type"] == "hysteria2" and "ports" in node:
            pass
        elif isinstance(node.get("port-range"), str) and "-" in node["port-range"] and "," not in node["port-range"]:
            normalize_mport(node["port-range"])
        else:
            raise ValueError(f"第 {index} 个节点缺少 port / port-range")
    try:
        json.dumps(node, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError(f"第 {index} 个节点包含无法保存的字段") from None
    return node


def _transport(node, network, host="", path="", service=""):
    network = network or "tcp"
    if network not in ("tcp", "ws", "httpupgrade", "grpc", "http", "h2"):
        raise ValueError("不支持的节点传输类型")
    if network == "tcp":
        return
    if network == "httpupgrade":
        node["network"] = "ws"
        node["ws-opts"] = {
            "path": path or "/",
            "headers": {"Host": host} if host else {},
            "v2ray-http-upgrade": True,
        }
        return
    node["network"] = network
    if network == "ws":
        node["ws-opts"] = {"path": path or "/", "headers": {"Host": host} if host else {}}
    elif network == "grpc":
        node["grpc-opts"] = {"grpc-service-name": service or path}
    elif network == "h2":
        node["h2-opts"] = {"host": [host] if host else [], "path": path or "/"}
    else:
        node["http-opts"] = {"path": [path or "/"], "headers": {"Host": [host]} if host else {}}


def parse_link(link):
    link = normalize_links(link)
    scheme, payload = link.split("://", 1)
    scheme = scheme.lower()
    scheme = ALIASES.get(scheme, scheme)
    link = scheme + "://" + payload
    if scheme not in SCHEMES:
        raise ValueError("不支持的节点协议")
    if scheme == "ssr":
        decoded = decode64(payload)
        main, _, query = decoded.partition('/?')
        server, port, protocol, cipher, obfs, password = main.rsplit(':', 5)
        q = _unique_fields(parse_qsl(query))
        node = {'type':'ssr', 'name':decode64(q['remarks']) if q.get('remarks') else 'ssr',
                'server':server.strip('[]'), 'port':int(port), 'protocol':protocol, 'cipher':cipher,
                'obfs':obfs, 'password':decode64(password), 'udp':True}
        for source, target in [('obfsparam','obfs-param'),('protoparam','protocol-param')]:
            if q.get(source): node[target]=decode64(q[source])
    elif scheme == "vmess":
        v = json.loads(decode64(payload.split("#", 1)[0]), object_pairs_hook=_unique_fields)
        node = {"name": v.get("ps") or "vmess", "type": "vmess", "server": v["add"],
                "port": int(v["port"]), "uuid": v["id"], "alterId": int(v.get("aid") or 0),
                "cipher": v.get("scy") or "auto", "tls": v.get("tls") == "tls", "udp": True}
        if node["tls"]:
            node["servername"] = v.get("sni") or v.get("host") or v["add"]
            if v.get("alpn"):
                node["alpn"] = v["alpn"].split(",") if isinstance(v["alpn"], str) else v["alpn"]
            skip = _skip_certificate(v)
            if skip is not None:
                node["skip-cert-verify"] = skip
            if v.get("fp"): node["client-fingerprint"] = v["fp"]
        _transport(node, v.get("net"), v.get("host", ""), v.get("path", ""))
    else:
        if scheme == "ss" and "@" not in payload.split("#", 1)[0]:
            raw, sep, fragment = payload.partition("#")
            link = "ss://" + decode64(raw) + (sep + fragment if sep else "")
        u = urlsplit(link)
        q = _unique_fields(parse_qsl(u.query, keep_blank_values=True))
        if "sni" in q and "peer" in q and q["sni"] != q["peer"]:
            raise LinkImportError("SNI 参数冲突")
        common = {'sni','peer','fp','alpn','insecure','allowInsecure','allow_insecure','skip-cert-verify'}
        ignored_benign = {
            'spx', 'spiderX', 'spider-x', 'authority', 'tfo', 'uot', 'udp',
            'upmbps', 'downmbps', 'aid', 'alterId', 'level', 'remark', 'remarks', 'group',
        }
        known = {
            'ss': {'plugin'}, 'vless': {'encryption','flow','security','pbk','sid','type','host','path','serviceName','headerType'},
            'trojan': {'type','host','path','serviceName','security','headerType'}, 'anytls': {'security'},
            'hysteria2': {'obfs','obfs-password','security','pinSHA256','mport'}, 'tuic': {'congestion_control','udp_relay_mode','security'},
            'hysteria': {'auth','protocol','upmbps','downmbps','up','down','obfs','obfsParam'},
            'snell': {'psk','version','obfs','obfs-host'},
            'wireguard': {'private-key','publickey','public-key','address','ip','reserved','mtu','presharedkey','pre-shared-key'},
            'mieru': {'transport','multiplexing'}, 'ssh': {'private-key'},
        }
        if set(q) - common - ignored_benign - known.get(scheme, set()):
            raise LinkImportError('含有暂未支持的查询参数，请使用原生 Clash YAML/JSON 保留完整字段')
        if q.get('headerType') not in (None, '', 'none') or q.get('encryption') not in (None, '', 'none'):
            raise ValueError('该传输变体请使用 Clash YAML/JSON 节点配置')
        node = {"name": unquote(u.fragment) or scheme, "type": {"hy2": "hysteria2", "https": "http"}.get(scheme, scheme),
                "server": u.hostname, "port": u.port, "udp": True}
        user, password = unquote(u.username or ""), unquote(u.password or "")
        if scheme == "ss":
            credentials = (user + ":" + password) if u.password is not None else decode64(user)
            node["cipher"], node["password"] = credentials.split(":", 1)
            if common.intersection(q):
                raise LinkImportError("SS 不支持独立 TLS 参数")
            if "plugin" in q:
                node["plugin"], node["plugin-opts"] = _parse_plugin(q["plugin"])
        elif scheme == "vless":
            node["uuid"] = user
            if q.get("flow"): node["flow"] = q["flow"]
            security = q.get("security", "none")
            if security not in ("none", "tls", "reality"):
                raise ValueError("不支持的 VLESS 安全类型")
            node["tls"] = security in ("tls", "reality")
            if security == "reality":
                if not q.get("pbk"): raise ValueError("Reality 缺少公钥")
                node["reality-opts"] = {"public-key": q["pbk"], "short-id": q.get("sid", "")}
                node["client-fingerprint"] = q.get("fp") or "chrome"
            _transport(node, q.get("type"), q.get("host", ""), q.get("path", ""), q.get("serviceName", ""))
        elif scheme in ("trojan", "anytls"):
            node["password"] = user + (":" + password if u.password is not None else "")
            if scheme == 'trojan':
                _transport(node, q.get("type"), q.get("host", ""), q.get("path", ""), q.get("serviceName", ""))
            if q.get('security') not in (None, '', 'tls'):
                raise LinkImportError('该协议只支持 TLS；Mihomo AnyTLS 不支持 Reality')
        elif scheme in ("hysteria2", "hy2"):
            if q.get('security') not in (None, '', 'tls'):
                raise LinkImportError('Hysteria2 只支持 TLS 安全类型')
            node["password"] = user + (":" + password if u.password is not None else "")
            if 'pinSHA256' in q:
                pin = q['pinSHA256'].replace(':', '').lower()
                if not re.fullmatch(r'[0-9a-f]{64}', pin):
                    raise LinkImportError('pinSHA256 必须是 64 位十六进制 SHA256 证书指纹，可带冒号分隔')
                node['fingerprint'] = pin
            if q.get("obfs"):
                node.update(obfs=q["obfs"])
                node["obfs-password"] = q.get("obfs-password", "")
            if "obfs-password" in q and not q.get("obfs"):
                raise LinkImportError("缺少 obfs 类型")
            if "mport" in q:
                node["ports"] = normalize_mport(q["mport"])
                if node["port"] is None:
                    del node["port"]
        elif scheme == "tuic":
            if q.get('security') not in (None, '', 'tls'):
                raise LinkImportError('TUIC 只支持 TLS 安全类型')
            node.update(uuid=user, password=password)
            for key in ("congestion_control", "udp_relay_mode"):
                if q.get(key): node[key.replace("_", "-")] = q[key]
        elif scheme == "hysteria":
            node['auth-str'] = q.get('auth') or user
            node['protocol'] = q.get('protocol', 'udp')
            node['up'] = q.get('upmbps') or q.get('up') or '10'
            node['down'] = q.get('downmbps') or q.get('down') or '50'
            if q.get('obfsParam'): node['obfs'] = q['obfsParam']
            if q.get('peer'): node['sni'] = q['peer']
        elif scheme == "snell":
            node['psk'] = user or q.get('psk', '')
            node['version'] = int(q.get('version', '3'))
            if q.get('obfs'):
                node['obfs-opts'] = {'mode':q['obfs'], 'host':q.get('obfs-host', '')}
        elif scheme == "wireguard":
            node['private-key'] = user or q.get('private-key', '')
            node['public-key'] = q.get('publickey') or q.get('public-key', '')
            addresses = (q.get('address') or q.get('ip') or '').split(',')
            for address in addresses:
                if address: node['ipv6' if ':' in address else 'ip'] = address.split('/')[0]
            if q.get('reserved'): node['reserved'] = [int(x) for x in q['reserved'].split(',')]
            if q.get('mtu'): node['mtu'] = int(q['mtu'])
            if q.get('presharedkey') or q.get('pre-shared-key'):
                node['pre-shared-key'] = q.get('presharedkey') or q['pre-shared-key']
        elif scheme == 'mieru':
            node.update(username=user, password=password, transport=q.get('transport', 'TCP').upper())
            if q.get('multiplexing'): node['multiplexing'] = q['multiplexing']
        elif scheme == 'ssh':
            node.update(username=user, password=password)
            if q.get('private-key'): node['private-key'] = q['private-key']
        else:
            if user: node.update(username=user, password=password)
            if scheme == "https": node["tls"] = True
        if q.get("sni") or q.get("peer"):
            node["servername" if scheme == "vless" else "sni"] = q.get("sni") or q["peer"]
        if q.get("fp"): node["client-fingerprint"] = q["fp"]
        if q.get('peer') and scheme == 'hysteria': node['sni'] = q['peer']
        if q.get("alpn"): node["alpn"] = q["alpn"].split(",")
        skip_certificate = _skip_certificate(q)
        if skip_certificate is not None:
            node["skip-cert-verify"] = skip_certificate
    for key in ('server', 'sni', 'servername'):
        if key in node:
            node[key] = _hostname(node[key])
    has_valid_port = isinstance(node.get("port"), int) and 1 <= node["port"] <= 65535
    has_hy2_mport = node["type"] == "hysteria2" and "port" not in node and "ports" in node
    if not node.get("server") or not (has_valid_port or has_hy2_mport):
        raise ValueError("节点缺少合法的服务器地址或端口")
    if node["type"] in ("vless", "vmess", "tuic") and not node.get("uuid"):
        raise ValueError("节点缺少 UUID")
    return node


def parse_node_source(value):
    value = normalize_links(value)
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        try:
            return parse_clash_nodes(value)
        except (ValueError, yaml.YAMLError):
            raise ValueError("无效的 Clash YAML/JSON 节点配置，请检查 type、server 和 port 等必填项") from None
    links = [s.strip() for s in re.split(r"[|\r\n]+", normalize_links(value)) if s.strip()]
    if not links:
        raise ValueError("节点链接为空")
    result = []
    for index, link in enumerate(links, 1):
        try:
            result.append(parse_link(link))
        except LinkImportError as exc:
            raise ValueError(f"第 {index} 个节点链接：{exc}") from None
        except Exception:
            # Credentials and full URIs must not leak via parser exceptions.
            raise ValueError(f"第 {index} 个节点链接无效或使用了不支持的传输参数") from None
    return result


def _normalize_node_text(value):
    # Decode only copied indentation/Markdown syntax. Never HTML-unescape
    # arbitrary values: passwords and URLs may intentionally contain entities.
    lines = []
    for line in value.lstrip('\ufeff').splitlines():
        line = re.sub(r'^(?:[ \t]|&#(?:x20|32|xa0|160);|&nbsp;)+',
                      lambda m: re.sub(r'&#(?:x20|32|xa0|160);|&nbsp;', ' ', m[0], flags=re.I),
                      line, flags=re.I)
        line = re.sub(r'^(\s*)\\-(?=\s)', r'\1-', line)
        # Markdown hard breaks after structural tokens or a complete share URI.
        if re.search(r'[:}\]]\\\s*$', line) or re.match(r'\s*[\w+.-]+\\?://.*\\\s*$', line):
            line = re.sub(r'\\\s*$', '', line)
        lines.append(line)
    return textwrap.dedent('\n'.join(lines)).strip()


def _document_nodes(text):
    try:
        data = _load_document(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        return None
    entries = data.get('proxies', [data]) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        return None
    nodes, skipped = [], 0
    for index, entry in enumerate(entries, 1):
        try:
            nodes.append(parse_link(entry) if isinstance(entry, str) else _clash_node(entry, index))
        except Exception:
            skipped += 1
    return (nodes, skipped) if nodes else None


def extract_node_source(value, *, _depth=0):
    """Return (valid nodes, skipped entries), without echoing credentials.

    Native YAML/JSON is tried before repairing copied Markdown. Extraction is
    bounded, and only node-shaped lines are recovered from surrounding prose.
    """
    if _depth > 3:
        raise ValueError('节点内容嵌套过深')
    original = value.lstrip('\ufeff').strip()
    if result := _document_nodes(original):
        return result
    text = _normalize_node_text(value)
    if text != original and (result := _document_nodes(text)):
        return result

    # Fences may be surrounded by explanatory text, and there may be several.
    blocks = re.findall(r'^\s*(`{3,}|~{3,})[^\n]*\n(.*?)^\s*\1\s*$', text, re.M | re.S)
    if blocks:
        nodes, skipped = [], 0
        for _, block in blocks:
            try:
                found, ignored = extract_node_source(block, _depth=_depth + 1)
                nodes.extend(found)
                skipped += ignored
            except ValueError:
                skipped += 1
        if nodes:
            return nodes, skipped

    nodes, skipped = [], 0
    for line in text.splitlines():
        line = re.sub(r'^\s*(?:[-*+]\s+|\d+[.)]\s+)?', '', line).strip()
        if line.startswith('{'):
            try:
                nodes.append(_clash_node(_load_document(line), len(nodes) + skipped + 1))
            except (ValueError, yaml.YAMLError, RecursionError):
                skipped += 1
        elif re.match(r'^[\w+.-]+\\?://', line):
            for link in line.split('|'):
                try:
                    nodes.append(parse_link(link))
                except Exception:
                    skipped += 1
    if nodes:
        return nodes, skipped

    compact = re.sub(r'\s+', '', text)
    if compact and re.fullmatch(r'[A-Za-z0-9+/_-]+={0,2}', compact):
        try:
            return extract_node_source(decode64(compact), _depth=_depth + 1)
        except (ValueError, UnicodeError):
            pass
    # Retain the existing useful, sanitized single-link diagnostics.
    parse_node_source(text)
    raise ValueError('未提取到有效节点，请输入分享链接或 Clash YAML/JSON 节点配置')


def import_source(value):
    """Normalize one stored source and return import counts for the UI."""
    if len(value) > MAX_SOURCE_LENGTH:
        raise ValueError(f'节点配置最多 {MAX_SOURCE_LENGTH} 个字符')
    normalized = normalize_links(value)
    if not is_node_source(normalized):
        if len(normalized) > MAX_SUBSCRIPTION_URL_LENGTH:
            raise ValueError(f'订阅地址最多 {MAX_SUBSCRIPTION_URL_LENGTH} 个字符')
        try:
            parsed = urlsplit(normalized)
            if not parsed.hostname or parsed.port == 0:
                raise ValueError
        except ValueError:
            raise ValueError('订阅地址格式无效，请检查域名和端口') from None
        return normalized, {}
    parts = [part.strip() for part in re.split(r'[|\r\n]+', normalized) if part.strip()]
    if (len(parts) > 1 and re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', normalized)
            and any(not is_node_source(part) for part in parts)):
        raise ValueError('订阅地址请在新增处批量添加，并与节点分享链接或配置分开提交')
    nodes, skipped = extract_node_source(value)
    if len(nodes) > MAX_SOURCE_NODES:
        raise ValueError(f'节点数超过单个订阅源上限 {MAX_SOURCE_NODES}')
    # Store only extracted nodes; full configs can contain unrelated rules,
    # proxies can contain arbitrary future fields that must survive unchanged.
    normalized = json.dumps({'proxies': nodes}, ensure_ascii=False)
    if len(normalized) > MAX_SOURCE_LENGTH:
        raise ValueError(f'提取后的节点配置最多 {MAX_SOURCE_LENGTH} 个字符')
    return normalized, {'imported_nodes': len(nodes), 'skipped_entries': skipped}


def import_sources(value):
    """Import a batch of remote URLs or one local node source, before saving any."""
    if len(value) > MAX_SOURCE_LENGTH:
        raise ValueError(f'输入内容最多 {MAX_SOURCE_LENGTH} 个字符')
    normalized = normalize_links(value)
    parts = [part.strip() for part in re.split(r'[|\r\n]+', normalized) if part.strip()]
    if (len(parts) > 1 and re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', normalized)
            and any(not is_node_source(part) for part in parts)):
        if not all(not is_node_source(part) for part in parts):
            raise ValueError('批量订阅地址须为 HTTP(S) 地址，用换行或 | 分隔；请与节点分享链接或配置分开提交')
        urls = []
        for index, part in enumerate(parts, 1):
            try:
                urls.append(import_source(part)[0])
            except ValueError as exc:
                raise ValueError(f'第 {index} 个订阅地址：{exc}') from None
        return urls, {}
    url, imported = import_source(value)
    return [url], imported


def validate_source(value):
    return import_source(value)[0]


def source_identity(value):
    """Compare source content, independent of display name or JSON key order.

    Normalize older sources too, including share links saved before local
    imports used JSON. Keep URL paths, query strings and tokens unchanged.
    An unparseable legacy source must not prevent managing other sources.
    """
    value = normalize_links(value)
    if not is_node_source(value):
        return value
    try:
        normalized, _ = import_source(value)
        return json.dumps(json.loads(normalized), ensure_ascii=False, sort_keys=True)
    except ValueError:
        return value
