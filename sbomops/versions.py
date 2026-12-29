"""sbomops 自身の版、syft / trivy の現行の版と GitHub Releases にある最新の版、trivy の脆弱性 DB の版を調べる
(run の開始時のログ・通知・`sbomops versions` で表示)"""
from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.request

from . import __version__
from .scan import find_tool
from .util import fmt_utc, log, parse_iso, strip_urls

UA = "sbomops/1.0"
# (名前, GitHub のリポジトリ, その JSON で版が入っているキー)
TOOLS = [
    ("syft", "anchore/syft", "version"),
    ("trivy", "aquasecurity/trivy", "Version"),
]
SELF_REPO = "tndkn1/sbom-ops"
SELF_TAG = r"v([0-9]+\.[0-9]+\.[0-9]+)"   # ほかの形のタグは比べられないので、更新ありにしない
LATEST_URL = "https://api.github.com/repos/{repo}/releases/latest"


def _log_detail(what: str, e: Exception) -> None:
    """失敗の詳細はログにだけ残す。戻り値の理由は通知に載るので、URL や実行パスを含めない"""
    log.info("tools: %s: %s", what, strip_urls(str(e))[:200])


def _args(cfg: dict, name: str) -> list[str]:
    """版を JSON で出す引数。trivy は DB の情報も出すように cache-dir を渡す"""
    if name == "syft":
        return ["version", "-o", "json"]
    a = ["version"]
    if cfg.get("data_dir"):
        a += ["--cache-dir", os.path.join(cfg["data_dir"], "trivy-cache")]
    return a + ["--format", "json"]


def version_json(cfg: dict, name: str) -> tuple[dict | None, str]:
    """(`<tool> version` の JSON, 取れなかった理由)"""
    try:
        exe = find_tool(cfg, name)
    except FileNotFoundError:
        return None, "見つからない"
    try:
        r = subprocess.run([exe, *_args(cfg, name)], capture_output=True, text=True, timeout=60)
        j = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        _log_detail(f"{name} の版を読めない", e)
        return None, "版を読めない"
    if not isinstance(j, dict):
        return None, "版を読めない"
    return j, ""


def current(j: dict | None, err: str, key: str) -> tuple[str | None, str]:
    """(版, 取れなかった理由)"""
    if j is None:
        return None, err
    v = j.get(key)
    if not v or not isinstance(v, str):
        return None, "版を読めない"
    return v.removeprefix("v"), ""


def latest(repo: str, pattern: str = r"v?(.+)") -> tuple[str | None, str]:
    """(版, 取れなかった理由)。pattern はリリースのタグの形で、合わなければ取れなかったものとして扱う"""
    try:
        req = urllib.request.Request(LATEST_URL.format(repo=repo),
                                     headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            tag = json.load(r).get("tag_name")
    except Exception as e:  # noqa: BLE001
        _log_detail(f"{repo} の最新の版を取得できない", e)
        return None, "取得できない"
    m = re.fullmatch(pattern, tag) if isinstance(tag, str) else None
    if not m:
        return None, "取得できない"
    return m.group(1), ""


def _key(v: str) -> tuple[int, ...] | None:
    m = re.match(r"^(\d+(?:\.\d+)*)", v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def outdated(cur: str, new: str) -> bool:
    a, b = _key(cur), _key(new)
    if a is None or b is None:
        return cur != new
    return a < b


def latest_part(cur: str | None, new: str | None, new_err: str, check_latest: bool) -> tuple[str, str]:
    """(ログの水準 INFO|WARNING, 最新の版の部分)"""
    if not check_latest:
        return "INFO", " / 最新 - (tools.check_latest: false)"
    if not new:
        return "INFO", f" / 最新 ? ({new_err})"
    if cur and outdated(cur, new):
        return "WARNING", f" / 最新 {new} (更新あり)"
    return "INFO", f" / 最新 {new}"


def line(name: str, cur: str | None, cur_err: str, new: str | None, new_err: str,
         check_latest: bool, built: str | None = None) -> tuple[str, str]:
    """(ログの水準 INFO|WARNING, 表示する文)。built はビルド日時 (版の JSON にあるものだけ。trivy は出さない)"""
    s = f"{name}: 現行 {cur or '?'}"
    if cur and built:
        s += f" (ビルド {_ts(built)})"
    if not cur:
        s += f" ({cur_err})"
    level, part = latest_part(cur, new, new_err, check_latest)
    return level, s + part


def _ts(s) -> str:
    """trivy の時刻やビルド日時 (2026-12-15T13:08:55.247745082Z) を UTC の分までにする。読めなければそのまま返す"""
    if not s or not isinstance(s, str):
        return "?"
    if len(s) < 16 or s[10] != "T":
        return s
    try:
        # 小数秒は桁数によって Python 3.9 が読めない。分までしか出さないので捨てる
        return fmt_utc(parse_iso(re.sub(r"\.[0-9]+", "", s)))
    except (ValueError, OverflowError):
        return s


def db_line(j: dict | None) -> str:
    """trivy の脆弱性 DB の版 (スキーマ)・作成日時・取得日時。j は `trivy version` の JSON (None は実行できない)"""
    if j is None:
        return "trivy DB: ? (trivy を実行できない)"
    db = j.get("VulnerabilityDB")
    if not isinstance(db, dict) or not db:
        return "trivy DB: なし (run で取得する)"
    v = db.get("Version")
    return (f"trivy DB: v{v if v not in (None, '') else '?'} / 作成 {_ts(db.get('UpdatedAt'))}"
            f" / 取得 {_ts(db.get('DownloadedAt'))}")


def self_line(version: str, impl: str, commit: str = "", built: str = "") -> str:
    """sbomops 自身の版。コミットとビルド日時は、ビルド時に埋め込まれたものだけ出す"""
    s = f"sbomops: {version} ({impl} 版)"
    if commit:
        s += f" / コミット {commit[:7]}"
    if built:
        s += f" / ビルド {_ts(built)}"
    return s


def self_text() -> str:
    return self_line(__version__, "Python")   # Python 版にはビルドがない


def self_report(check_latest: bool) -> tuple[str, str]:
    """(ログの水準, sbomops 自身の版と最新のリリース)。知らせるだけで、更新はしない (ADR 0019)"""
    new, err = latest(SELF_REPO, SELF_TAG) if check_latest else (None, "")
    level, part = latest_part(__version__, new, err, check_latest)
    return level, self_text() + part


def db_report(cfg: dict) -> str:
    return db_line(version_json(cfg, "trivy")[0])


def report(cfg: dict) -> list[tuple[str, str]]:
    check = bool(cfg["tools"].get("check_latest", True))
    out = [self_report(check)]
    trivy_json = None
    for name, repo, key in TOOLS:
        j, err = version_json(cfg, name)
        if name == "trivy":
            trivy_json = j
        cur, cerr = current(j, err, key)
        new, nerr = latest(repo) if check else (None, "")
        built = (j or {}).get("buildDate")
        out.append(line(name, cur, cerr, new, nerr, check, built if isinstance(built, str) else None))
    out.append(("INFO", db_line(trivy_json)))
    return out
