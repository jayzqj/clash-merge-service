"""Serialize Mihomo configs without losing strings such as REALITY short-id 1e02."""
import re

import yaml


class _MihomoDumper(yaml.SafeDumper):
    pass


_MihomoDumper.add_implicit_resolver(
    "tag:yaml.org,2002:float",
    re.compile(r"^[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?\Z"),
    "-+0123456789.",
)


def dump_mihomo(document: dict, *, width: int | None = None) -> str:
    return yaml.dump(document, Dumper=_MihomoDumper, allow_unicode=True, sort_keys=False, width=width)
