"""Node display-name normalization.

Goal: each located node shows a flag emoji in Clash Verge, in one uniform
shape ``{score}% {flag} {country} {rest}`` — e.g.
``9%-台湾 A01 高带宽优化`` becomes ``9% 🇹🇼 台湾 A01 高带宽优化``,
and a static node ``3%-US-静态31🇺🇸「梅萨」 168.158.231.49`` becomes
``3% 🇺🇸 美国 静态31 168.158.231.49``.

Rules (deliberately conservative — the ini's group regexes match on
substrings of these names, so normalization must never delete a word
a regex relies on):
- Static nodes (``{CC}-静态{N}{flag}「{city}」 {IP}``) are rebuilt as
  ``{flag} {country-CN} 静态{N} {IP}``: the country code becomes its
  Chinese name, the ``「city」`` annotation is dropped, the flag and
  the IP stay. ``静态`` itself is kept, so the backend groups and
  dialer-proxy detection still match.
- A published country must belong to the displayed exit IP. Keep
  grouping keywords and replace stale locations and flags. Eligible
  nodes without a confirmed country get a neutral exit label.
- The score prefix is NOT added here; ``merge.prefix_purity_names``
  adds ``{score}% `` (percent + space) afterwards. ``normalize_name``
  strips a leading score prefix first (``5%-`` or ``5% ``), so it is
  safe to run on already-prefixed names too.
"""
from __future__ import annotations

import ipaddress
import re

# Country code -> Chinese name (short form, as used in node names).
CC_TO_CN = {
    "CN": "中国大陆",
    "US": "美国", "TW": "台湾", "JP": "日本", "SG": "新加坡", "HK": "香港",
    "KR": "韩国", "IN": "印度", "AU": "澳大利亚", "CA": "加拿大",
    "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰", "ES": "西班牙",
    "BR": "巴西", "SA": "沙特", "PL": "波兰", "SK": "斯洛伐克",
    "MY": "马来西亚", "NO": "挪威", "SE": "瑞典", "ZA": "南非",
    "IT": "意大利", "VN": "越南", "TH": "泰国", "RU": "俄罗斯",
    "TR": "土耳其", "AE": "阿联酋", "PH": "菲律宾", "ID": "印尼",
    "MX": "墨西哥", "AR": "阿根廷", "CL": "智利", "EG": "埃及",
    "NG": "尼日利亚", "KE": "肯尼亚", "IL": "以色列", "UA": "乌克兰",
    "CZ": "捷克", "AT": "奥地利", "CH": "瑞士", "FI": "芬兰",
    "DK": "丹麦", "BE": "比利时", "IE": "爱尔兰", "PT": "葡萄牙",
    "GR": "希腊", "NZ": "新西兰",
}
# Chinese name -> country code (longest names first for matching).
CN_TO_CC = {cn: cc for cc, cn in CC_TO_CN.items()}
CN_TO_CC["印度尼西亚"] = "ID"
_COUNTRY_CODES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW
""".split())

_FLAG_RX = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
SCORE_PREFIX = re.compile(
    r"^(?:(?P<ipquery>Q)?(?P<purity>\d+)%(?:-(?P<cf>\d+))?(?:-IG\d+%)? "
    r"|(?:(?P<ig_only_cf>\d+)-)?IG\d+% "
    r"|(?:(?P<legacy_cf>\d+)-)?(?:IG\d+-)?(?:(?P<legacy_purity>\d+)%[- ]|(?<=-) ))"
)
_STATIC_RX = re.compile(r"^([A-Z]{2})-静态(\d+)\s*(.*?)\s*$")
_IP_RX = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s*$")
_CITY_RX = re.compile(r"「[^」]*」")
UNKNOWN_EXIT = "🌐 出口未知"
FRONT_MARKER = "【本轮前置】"
FRONT_MARKER_RX = re.compile(r"【本轮前置(?:-\d+)?】")
EXIT_MARKER_RX = re.compile(r'(?<!\S)(?:🔄|⚠️)(?:\s+|$)')


def mark_rotation(name, rotation):
    marker = '🔄' if rotation == 'subnet' else '⚠️'
    flag = _FLAG_RX.search(name)
    score = SCORE_PREFIX.match(name)
    offset = score.end() if score else 0
    if name.startswith(UNKNOWN_EXIT, offset):
        offset += len(UNKNOWN_EXIT)
    elif flag:
        offset = flag.end()
        label = CC_TO_CN.get(country_from_name(name))
        if label and name[offset:].lstrip().startswith(label):
            offset = name.index(label, offset) + len(label)
    return ' '.join(filter(None, (name[:offset].rstrip(), marker, name[offset:].lstrip())))


def is_racknerd(proxy):
    return "racknerd" in str(proxy.get("name", "")).casefold()


RACKNERD_LABELS = {
    'vl-reality': 'VLESS Reality', 'vm-argo': 'VMess Argo', 'vm-ws': 'VMess WS',
    'hy2': 'Hysteria2', 'tu5': 'TUIC v5', 'anytls': 'AnyTLS',
}


def racknerd_name(name, country=None):
    base = strip_front_marker(name)
    match = re.fullmatch(r'(.+)-racknerd-[0-9a-f]{6}', base, re.IGNORECASE)
    if match and (label := RACKNERD_LABELS.get(match[1].lower())):
        return normalize_name(f'RackNerd · {label}', country)
    return re.sub('racknerd', 'RackNerd', base, flags=re.IGNORECASE)


def strip_front_marker(name: str) -> str:
    """Remove this service's display marker before matching or rebuilding names."""
    return re.sub(FRONT_MARKER_RX.pattern + r"\s*", "", str(name or "")).strip()


def valid_country_code(value: object) -> str | None:
    code = value.strip().upper() if isinstance(value, str) and value.isascii() else ""
    return code if code in _COUNTRY_CODES else None


def flag_for_cc(cc: str) -> str:
    """'US' -> '🇺🇸'. Unknown codes must not become placeholder flags."""
    code = valid_country_code(cc)
    if not code:
        return ""
    base = 0x1F1E6
    return chr(base + ord(code[0]) - ord("A")) + chr(base + ord(code[1]) - ord("A"))


_FLAG_TO_CC = {flag_for_cc(code): code for code in _COUNTRY_CODES}
_LOCATION_CN = {
    **{cn: cc for cn, cc in CN_TO_CC.items() if cc != "CN"},
    "澳门": "MO", "澳門": "MO",
    "美國": "US", "洛杉矶": "US", "洛杉磯": "US", "圣何塞": "US", "硅谷": "US",
    "纽约": "US", "西雅图": "US", "旧金山": "US", "芝加哥": "US", "达拉斯": "US",
    "韓國": "KR", "首尔": "KR", "首爾": "KR", "釜山": "KR",
    "东京": "JP", "東京": "JP", "大阪": "JP", "名古屋": "JP", "福冈": "JP",
    "狮城": "SG", "獅城": "SG", "台灣": "TW", "臺灣": "TW", "台北": "TW", "臺北": "TW",
    "台中": "TW", "高雄": "TW", "澳洲": "AU", "伦敦": "GB", "英國": "GB",
}
_LOCATION_CN_RX = re.compile("|".join(sorted(_LOCATION_CN, key=len, reverse=True)))
_LOCATION_EN = {
    "MAINLAND CHINA": "CN", "MACAU": "MO", "MACAO": "MO",
    "USA": "US", "UNITED STATES": "US", "AMERICA": "US", "LOS ANGELES": "US",
    "SAN JOSE": "US", "NEW YORK": "US", "SEATTLE": "US", "SAN FRANCISCO": "US",
    "CHICAGO": "US", "DALLAS": "US", "KOREA": "KR", "KOR": "KR", "SEOUL": "KR",
    "BUSAN": "KR", "JAPAN": "JP", "JPN": "JP", "TOKYO": "JP", "OSAKA": "JP",
    "SINGAPORE": "SG", "SGP": "SG", "HONG KONG": "HK", "HONGKONG": "HK", "HKG": "HK",
    "TAIWAN": "TW", "TWN": "TW", "TAIPEI": "TW", "INDIA": "IN", "AUSTRALIA": "AU",
    "CANADA": "CA", "UK": "GB", "UNITED KINGDOM": "GB", "BRITAIN": "GB", "GERMANY": "DE",
    "FRANCE": "FR", "NETHERLANDS": "NL", "SPAIN": "ES", "BRAZIL": "BR", "SAUDI ARABIA": "SA",
    "POLAND": "PL", "SLOVAKIA": "SK", "MALAYSIA": "MY", "NORWAY": "NO", "SWEDEN": "SE",
    "SOUTH AFRICA": "ZA", "ITALY": "IT", "VIETNAM": "VN", "THAILAND": "TH", "RUSSIA": "RU",
    "TURKEY": "TR", "UAE": "AE", "UNITED ARAB EMIRATES": "AE", "PHILIPPINES": "PH",
    "INDONESIA": "ID", "MEXICO": "MX", "ARGENTINA": "AR", "CHILE": "CL", "EGYPT": "EG",
    "NIGERIA": "NG", "KENYA": "KE", "ISRAEL": "IL", "UKRAINE": "UA", "CZECHIA": "CZ",
    "AUSTRIA": "AT", "SWITZERLAND": "CH", "FINLAND": "FI", "DENMARK": "DK",
    "BELGIUM": "BE", "IRELAND": "IE", "PORTUGAL": "PT", "GREECE": "GR", "NEW ZEALAND": "NZ",
}
_LOCATION_EN_RX = re.compile(r"(?<![A-Z])(?:" + "|".join(_LOCATION_EN).replace(" ", "[ _-]")
                             + r")(?![A-Z])", re.ASCII | re.IGNORECASE)
_NON_CN_CODES = tuple(code for code in CC_TO_CN if code != "CN")
_CODE_UPPER_PAT = (
    r"(?<![A-Za-z0-9])(?!(?:NO(?=\.\d)|ID(?=\s*[:=#])))(?:"
    + "|".join(_NON_CN_CODES)
    + r")(?![A-Za-z])"
)
_CODE_LOWER_PAT = (
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(code.lower() for code in _NON_CN_CODES)
    + r")(?=\d)"
)
_CODE_RX = re.compile(f"(?:{_CODE_UPPER_PAT}|{_CODE_LOWER_PAT})", re.ASCII)
_MAINLAND_RX = re.compile(
    r"中国大陆|中國大陸|大陆|大陸|中国|中國|(?<![A-Z.])(?:CHINA|CN)(?![A-Z])",
    re.ASCII | re.IGNORECASE,
)
_ARROW_RX = re.compile(r"(?:->|=>|→|⇒)")
_TRANSIT_ORIGIN_CC = {
    "沪": "CN", "深": "CN", "广": "CN", "京": "CN", "苏": "CN",
    "莞": "CN", "杭": "CN", "厦": "CN", "粤": "CN", "浙": "CN", "闽": "CN", "中": "CN",
    "港": "HK", "台": "TW", "日": "JP", "韩": "KR", "韓": "KR",
    "新": "SG", "狮": "SG", "獅": "SG", "美": "US", "英": "GB",
    "德": "DE", "法": "FR",
}
_TRANSIT_TARGET_CC = {
    "港": "HK", "台": "TW", "日": "JP", "韩": "KR", "韓": "KR",
    "新": "SG", "狮": "SG", "獅": "SG", "美": "US", "英": "GB",
    "德": "DE", "法": "FR", "俄": "RU",
}
_TRANSIT_PAIR_RX = re.compile(
    f"([{''.join(_TRANSIT_ORIGIN_CC)}])"
    r"(?:\s*(?:->|=>|→|⇒)\s*)?"
    f"([{''.join(_TRANSIT_TARGET_CC)}])"
    r"(?=$|[^A-Za-z\u4e00-\u9fff]|(?:IEPL|IPLC|BGP|CN2|GIA|VIP|PRO|MAX|PLUS|"
    r"专线|专線|直连|直連|中转|中轉|落地|优化|優化|线路|線路|入口|出口|节点|節點|家宽|家寬|原生|拉|线|線))",
    re.IGNORECASE,
)


def has_country_flag(name: str) -> bool:
    flags = _FLAG_RX.findall(name)
    return len(flags) == 1 and flags[0] in _FLAG_TO_CC


def country_from_name(name: str) -> str | None:
    """Read the advertised location before probing, without looking up the server IP."""
    for flag in _FLAG_RX.findall(name):
        if flag in _FLAG_TO_CC:
            return _FLAG_TO_CC[flag]
    static = _STATIC_RX.match(strip_score_prefix(name))
    if static and static[1] in _COUNTRY_CODES:
        return static[1]
    chinese = _LOCATION_CN_RX.search(name)
    if chinese:
        return _LOCATION_CN[chinese.group()]
    english = _LOCATION_EN_RX.search(name)
    if english:
        return _LOCATION_EN[english.group().upper().replace("-", " ").replace("_", " ")]
    code = _CODE_RX.search(name)
    if code:
        return code.group().upper()
    return 'CN' if _MAINLAND_RX.search(name) else None


def countries_in_name(name: str) -> list[str]:
    """Extract all distinct valid country codes mentioned in a node name."""
    text = str(name or "")
    found: list[tuple[int, str]] = []
    covered: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(start < c_end and end > c_start for c_start, c_end in covered)

    for m in _FLAG_RX.finditer(text):
        code = _FLAG_TO_CC.get(m.group())
        if code:
            found.append((m.start(), code))

    stripped = strip_score_prefix(text)
    static = _STATIC_RX.match(stripped)
    if static and static[1] in _COUNTRY_CODES:
        offset = len(text) - len(stripped)
        found.append((offset, static[1]))
        covered.append((offset, offset + 2))

    cn_masked = list(text)
    for m in _LOCATION_CN_RX.finditer(text):
        found.append((m.start(), _LOCATION_CN[m.group()]))
        covered.append((m.start(), m.end()))
        for idx in range(m.start(), m.end()):
            cn_masked[idx] = " "

    for m in _LOCATION_EN_RX.finditer(text):
        key = m.group().upper().replace("-", " ").replace("_", " ")
        found.append((m.start(), _LOCATION_EN[key]))
        covered.append((m.start(), m.end()))

    for m in _CODE_RX.finditer(text):
        if not _overlaps(m.start(), m.end()):
            found.append((m.start(), m.group().upper()))
            covered.append((m.start(), m.end()))

    mainland_matches = list(_MAINLAND_RX.finditer(text))
    for m in mainland_matches:
        for idx in range(m.start(), m.end()):
            cn_masked[idx] = " "

    masked_text = "".join(cn_masked)
    for m in _TRANSIT_PAIR_RX.finditer(masked_text):
        cc1 = _TRANSIT_ORIGIN_CC[m.group(1)]
        cc2 = _TRANSIT_TARGET_CC[m.group(2)]
        if cc1 != cc2:
            found.append((m.start(1), cc1))
            found.append((m.start(2), cc2))

    if mainland_matches:
        has_overseas = any(cc != "CN" for _, cc in found)
        if not has_overseas or _ARROW_RX.search(text):
            for m in mainland_matches:
                found.append((m.start(), "CN"))

    found.sort(key=lambda item: item[0])
    result: list[str] = []
    for _, cc in found:
        if cc not in result:
            result.append(cc)
    return result


def initial_country_decision(
    name: str,
    included: set[str] | frozenset[str],
) -> tuple[bool, str | None]:
    """Decide whether a node passes pre-probe country screening.

    Returns ``(allowed, country_tag)``. Multi-country or directional transit
    names that may exit in an included country are kept with ``country_tag=None``
    so exit probing decides their real country instead of dropping them early.
    """
    text = str(name or "")
    primary = country_from_name(text)
    if not included:
        return True, primary
    codes = countries_in_name(text)
    if _ARROW_RX.search(text):
        target = _ARROW_RX.split(text)[-1].strip()
        if not countries_in_name(target) and target not in _TRANSIT_TARGET_CC:
            return True, None
        if target in _TRANSIT_TARGET_CC and _TRANSIT_TARGET_CC[target] not in codes:
            codes.append(_TRANSIT_TARGET_CC[target])
        if not codes or not included.isdisjoint(codes):
            return True, None
        return False, primary or codes[0]
    if not codes:
        return True, None
    if len(codes) > 1 and not included.isdisjoint(codes):
        return True, None
    return codes[0] in included, primary or codes[0]


def resolved_country(name: str, record: dict) -> str | None:
    country = valid_country_code(record.get("country"))
    if country or record.get("requires_exit_country"):
        return country
    if _ARROW_RX.search(name) or len(countries_in_name(name)) > 1:
        return None
    return country_from_name(name)


def country_allowed(code: str | None, included: set[str] | frozenset[str]) -> bool:
    return bool(code and (not included or code in included))


def _prefix_score(name: str, *fields: str) -> int | None:
    match = SCORE_PREFIX.match(str(name or ""))
    if not match:
        return None
    for field in fields:
        if match.group(field) is not None:
            score = int(match.group(field))
            return score if 0 <= score <= 100 else None
    return None


def parse_score(name: str) -> int | None:
    """Read purity from current and legacy prefixes, excluding IG percentages."""
    return _prefix_score(name, "purity", "legacy_purity")


def parse_cf_score(name: str) -> int | None:
    """IPPure risk from a prefix such as ``35%-84-IG47%``."""
    return _prefix_score(name, "cf", "ig_only_cf", "legacy_cf")


def strip_score_prefix(name: str) -> str:
    return SCORE_PREFIX.sub("", str(name or ""), count=1)


def _normalize_static(base: str, code: str) -> str | None:
    """``US-静态31🇺🇸「梅萨」 168.158.231.49`` ->
    ``🇺🇸 美国 静态31 168.158.231.49``. Returns None when the name
    does not look like a static node."""
    m = _STATIC_RX.match(base)
    if not m:
        return None
    num, tail = m.group(2), m.group(3)
    ip_m = _IP_RX.search(tail)
    ip = ip_m.group(1) if ip_m else ""
    out = f"{flag_for_cc(code)} {CC_TO_CN.get(code, code)} 静态{num}"
    return f"{out} {ip}" if ip else out


def _exit_display_name(base: str, code: str | None) -> str:
    # Countries without a Chinese label are displayed as a flag plus ISO code.
    # Remove that pair together when renaming an already published node.
    if flag := _FLAG_RX.match(base):
        previous = _FLAG_TO_CC.get(flag[0])
        if previous and previous not in CC_TO_CN:
            base = re.sub(rf"^{flag[0]}\s*{previous}(?![A-Za-z])", "", base)
    base = _FLAG_RX.sub(" ", base).strip()
    if static := _STATIC_RX.match(base):
        tail = re.sub(r"^「[^」]*」", "", static[3])
        base = f"静态{static[2]} {tail}"

    base = _LOCATION_CN_RX.sub(" ", base)
    base = _LOCATION_EN_RX.sub(" ", base)

    # Preserve carrier names and CN2, which are used in group filters.
    def remove_mainland(match):
        tail = match.string[match.end():match.end() + 3]
        if match[0].upper() == "CN" and re.match(r"2(?!\d)", tail):
            return match[0]
        if match[0] in ("中国", "中國") and tail.startswith(("移动", "移動", "联通", "聯通", "电信", "電信", "广电", "廣電")):
            return match[0]
        return " "

    base = _MAINLAND_RX.sub(remove_mainland, base)
    base = _CODE_RX.sub(" ", base)
    base = _TRANSIT_PAIR_RX.sub(" ", base)
    if _ARROW_RX.search(base):
        parts = [part.strip() for part in _ARROW_RX.split(base)]
        base = " ".join(part for part in parts if part not in _TRANSIT_ORIGIN_CC and part not in _TRANSIT_TARGET_CC)
    base = re.sub(r"\[\s*\]|\(\s*\)|【\s*】|「\s*」|（\s*）", " ", base)
    base = re.sub(r"(?<=[\[【(（「])\s+|\s+(?=[\]】)）」])", "", base)
    rest = " ".join(base.strip(" -_|/·").split())
    label = f"{flag_for_cc(code)} {CC_TO_CN.get(code, code)}" if code else UNKNOWN_EXIT
    return f"{label} {rest}".rstrip()


def has_exit_label(name: str) -> bool:
    if UNKNOWN_EXIT not in name:
        return has_country_flag(name)
    base = FRONT_MARKER_RX.sub("", strip_score_prefix(name), count=1).strip()
    return (not _FLAG_RX.search(base) and base.count(UNKNOWN_EXIT) == 1
            and (base == UNKNOWN_EXIT or base.startswith(UNKNOWN_EXIT + " ")))


def published_exit_name(name: str, country: str | None, *, offline_racknerd=False) -> str:
    """Use only this round's exit attribution. The verified address is appended later."""
    base = strip_front_marker(strip_score_prefix(name))
    base = EXIT_MARKER_RX.sub("", base).strip()
    # A duplicate number may follow an address from a previous subscription.
    suffix = re.search(r" \(\d+\)$", base)
    number = suffix[0] if suffix else ""
    body = base.removesuffix(number)
    while body:
        head, _, tail = body.rpartition(" ")
        try:
            ipaddress.ip_address(tail.strip("[]"))
        except ValueError:
            break
        body = head.rstrip()
    if (offline_racknerd and body + number == base and UNKNOWN_EXIT not in base
            and not _FLAG_RX.search(base) and not countries_in_name(base)):
        return base
    body = body.replace(UNKNOWN_EXIT, "").strip()
    return _exit_display_name(body + number, valid_country_code(country))


def normalize_name(name: str, country_code: str | None = None) -> str:
    """Use one flag, retaining non-location text for grouping and front selection."""
    base = strip_front_marker(strip_score_prefix(name))
    if exit_code := valid_country_code(country_code):
        return _exit_display_name(base, exit_code)
    code = country_from_name(base)
    if not code:
        return base
    rebuilt = _normalize_static(base, code)
    if rebuilt is not None:
        return rebuilt
    flag = flag_for_cc(code)
    if _FLAG_RX.findall(base) == [flag] and country_from_name(_FLAG_RX.sub("", base)) in (None, code):
        return base
    base = _FLAG_RX.sub("", base).strip()
    if country_from_name(base) not in (None, code):
        base = _LOCATION_CN_RX.sub("", base)
        base = _LOCATION_EN_RX.sub("", base)
        if code == 'CN':
            base = _MAINLAND_RX.sub('', base)
        base = _CODE_RX.sub("", base).strip(" -_|/·")
    label = CC_TO_CN.get(code, code)
    if code == 'CN' and label not in base:
        base = re.sub(r'^(?:中國大陸|大陆|大陸|中国|中國|Mainland China|China|CN)(?=$|[\s_-])', '', base, flags=re.IGNORECASE).lstrip(' -_')
    if label in base:
        return base.replace(label, f"{flag} {label}", 1)
    return f"{flag} {label} {base}".strip()
