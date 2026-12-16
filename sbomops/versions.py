"""syft / trivy の現行の版と、GitHub Releases にある最新の版を調べる (run の開始時と `sbomops versions` で表示)"""
from __future__ import annotations

import json
import re
import subprocess
import urllib.request

from .scan import find_tool

UA = "sbomops/1.0"
# (名前, GitHub のリポジトリ, 版を JSON で出す引数, その JSON で版が入っているキー)
TOOLS = [
    ("syft", "anchore/syft", ["version", "-o", "json"], "version"),
    ("trivy", "aquasecurity/trivy", ["version", "--format", "json"], "Version"),
]
LATEST_URL = "https://api.github.com/repos/{repo}/releases/latest"


def current(cfg: dict, name: str, args: list[str], key: str) -> tuple[str | None, str]:
    """(版, 取れなかった理由)"""
    try:
        exe = find_tool(cfg, name)
    except FileNotFoundError:
        return None, "見つからない"
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=60)
        v = json.loads(r.stdout).get(key)
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as e:
        return None, f"版を読めない: {str(e)[:100]}"
    if not v or not isinstance(v, str):
        return None, "版を読めない"
    return v.removeprefix("v"), ""


def latest(repo: str) -> tuple[str | None, str]:
    """(版, 取れなかった理由)"""
    try:
        req = urllib.request.Request(LATEST_URL.format(repo=repo),
                                     headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            tag = json.load(r).get("tag_name")
    except Exception as e:  # noqa: BLE001
        return None, f"取得できない: {str(e)[:100]}"
    if not tag or not isinstance(tag, str):
        return None, "取得できない"
    return tag.removeprefix("v"), ""


def _key(v: str) -> tuple[int, ...] | None:
    m = re.match(r"^(\d+(?:\.\d+)*)", v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def outdated(cur: str, new: str) -> bool:
    a, b = _key(cur), _key(new)
    if a is None or b is None:
        return cur != new
    return a < b


def line(name: str, cur: str | None, cur_err: str, new: str | None, new_err: str,
         check_latest: bool) -> tuple[str, str]:
    """(ログの水準 INFO|WARNING, 表示する文)"""
    s = f"{name}: 現行 {cur or '?'}"
    if not cur:
        s += f" ({cur_err})"
    if not check_latest:
        return "INFO", s + " / 最新 - (tools.check_latest: false)"
    s += f" / 最新 {new or '?'}"
    if not new:
        return "INFO", s + f" ({new_err})"
    if cur and outdated(cur, new):
        return "WARNING", s + " (更新あり)"
    return "INFO", s


def report(cfg: dict) -> list[tuple[str, str]]:
    check = bool(cfg["tools"].get("check_latest", True))
    out = []
    for name, repo, args, key in TOOLS:
        cur, cerr = current(cfg, name, args, key)
        new, nerr = latest(repo) if check else (None, "")
        out.append(line(name, cur, cerr, new, nerr, check))
    return out
