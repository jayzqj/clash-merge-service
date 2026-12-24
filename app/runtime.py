"""Platform paths, the published-output location and the subscription token.

Stage 1: Windows desktop/EXE mode and autorun helpers have been removed.
"""
import copy
import os
import re
import secrets
from pathlib import Path

TOKEN_FILE = "subscription.token"
SUBSCRIPTION_API_TOKEN_FILE = "subscription-api.token"
SCORE_INGEST_API_TOKEN_FILE = "ippure-ingest-api.token"
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,128}")


def resource_root() -> Path:
    return Path(__file__).resolve().parent.parent


def output_root(config_path) -> Path:
    """The only directory the published YAML may be written to:
    ``<dir of config.json>/output``."""
    return Path(config_path).parent / "output"


def default_output_path(config_path) -> Path:
    return output_root(config_path) / "jay_filtered.yaml"


def valid_token(token: str) -> bool:
    return bool(token) and _TOKEN_RE.fullmatch(token) is not None


def ensure_subscription_token(directory) -> str:
    """Read ``<directory>/subscription.token``, creating it (mode 0600)
    on first start. The token is the only secret in the subscription URL."""
    return _ensure_token(directory, TOKEN_FILE)


def ensure_subscription_api_token(directory) -> str:
    """A separate, persistent 256-bit credential for source add/delete cookies."""
    return _ensure_token(directory, SUBSCRIPTION_API_TOKEN_FILE)


def ensure_score_ingest_api_token(directory) -> str:
    """A separate persistent 256-bit credential for external score ingestion."""
    return _ensure_token(directory, SCORE_INGEST_API_TOKEN_FILE)


def _ensure_token(directory, filename) -> str:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(secrets.token_urlsafe(32))
    token = path.read_text(encoding="utf-8").strip()
    if not valid_token(token):
        raise RuntimeError(f"{path} 内容无效（应为 32–128 位 URL 安全字符），删除该文件后重启可重新生成")
    return token


def public_base() -> str:
    """Public origin from env ``CLASH_MERGE_PUBLIC_BASE``, e.g.
    ``https://xiuyuan.9527653.xyz``. Empty when unset or not an https origin."""
    base = os.environ.get("CLASH_MERGE_PUBLIC_BASE", "").strip().rstrip("/")
    return base if re.fullmatch(r"https://[^/\s?#@]+", base) else ""


def subscription_url(format: str = "clash") -> str:
    """Full private subscription URL, or "" when it cannot be built."""
    filename = {"clash": "jay_filtered.yaml", "v2rayn": "jay_filtered.txt"}[format]
    token = os.environ.get("CLASH_MERGE_SUB_TOKEN", "")
    base = public_base()
    if not base or not valid_token(token):
        return ""
    return base + "/subscription/" + token + "/" + filename


def defaults_for_platform(defaults: dict) -> dict:
    return copy.deepcopy(defaults)
