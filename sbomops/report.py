"""SBOM と照合結果の一覧を Markdown にする (docs/adr/0020)。状態 DB と保存済みの SBOM を読むだけで、スキャンや照合はしない"""
from __future__ import annotations

import datetime as dt
import json
import re

from . import policy
from .config import SEVERITIES
from .store import Store
from .util import fmt_utc, log, parse_iso

MAX_PLACES = 5       # 1 行に出す場所の数
NOT_PACKAGE = ("file", "operating-system")   # パッケージではない CycloneDX の component

_SPACE = re.compile("[\\x00-\\x20\\x7f-\\xa0\\u2028\\u2029]+")
_URL = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&'*+,;=%-]+")


def _clean(s) -> str:
    """改行・制御文字で表が崩れないように 1 行にする"""
    return re.sub("[\ud800-\udfff]", "\ufffd", _SPACE.sub(" ", str(s or ""))).strip(" ")


def _code(s) -> str:
    """表の中のコード。中の HTML・リンク・@メンションは効かない"""
    s = _clean(s).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s else "-"


def _text(s) -> str:
    return re.sub(r"([\\`*_\[\]<>|~&])", r"\\\1", _clean(s)) or "-"


def _time(s) -> str:
    try:
        t = parse_iso(s)
    except ValueError:
        t = None
    return fmt_utc(t) if t else "-"


def _table(head: list[str], rows: list[list], right: int | None = None) -> list[str]:
    """right は右寄せにし始める列の番号 (そこから数の列が続く)"""
    out = ["| " + " | ".join(head) + " |",
           "|" + "|".join("---:" if right is not None and i >= right else "---" for i in range(len(head))) + "|"]
    return out + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows] + [""]


def packages(sbom_path: str) -> list[tuple[str, str, str]]:
    """SBOM の (名前, 版, 種類) を重複なしで返す"""
    with open(sbom_path, encoding="utf-8", errors="replace") as f:
        bom = json.load(f)
    out = set()
    for c in bom.get("components") or []:
        if c.get("type") in NOT_PACKAGE:
            continue
        name = (c["group"] + ":" if c.get("group") else "") + (c.get("name") or "")
        kind = next((p.get("value") or "" for p in c.get("properties") or []
                     if p.get("name") == "syft:package:type"), "")
        out.add((name, c.get("version") or "", kind))
    return sorted(out)


def _severity(r) -> str:
    return r["severity"] if r["severity"] in SEVERITIES else "UNKNOWN"


def _is_active(r) -> bool:
    return (r["class"] or "active") == "active"


def _is_notify(r) -> bool:
    return bool(r["eligible"]) and _is_active(r)


def _class(r) -> str:
    if not _is_active(r):
        return _code(r["class"])
    return "通知対象" if r["eligible"] else "通知条件外"


def _risk(r) -> str:
    epss = "-" if r["epss"] is None else f"{r['epss']:.2f}" if r["epss"] >= 0.01 else "0.01 未満"
    return ("**KEV** / " if r["kev"] else "") + epss


def _vuln_rows(rows: list, show_class: bool) -> list[list[str]]:
    """同じ脆弱性・パッケージ・版 (と分類) を 1 行にまとめる"""
    groups: dict[tuple, list] = {}
    for r in rows:
        k = (r["vuln_id"], r["pkg"], r["version"] or "", r["fixed"] or "", _class(r) if show_class else "")
        groups.setdefault(k, []).append(r)
    out = []
    for g in groups.values():
        r = g[0]
        vid = _text(r["vuln_id"])
        if _URL.fullmatch(r["url"] or ""):
            vid = f"[{vid}]({r['url']})"
        places = [_code(x["unit"]) + (f" {_code(x['location'])}" if x["location"] else "") for x in g]
        more = [f"ほか {len(places) - MAX_PLACES} か所"] if len(places) > MAX_PLACES else []
        out.append([vid, _code(r["pkg"]), _code(r["version"]), _code(r["fixed"]) if r["fixed"] else "なし", _risk(r),
                    *([_class(r)] if show_class else []), _text(r["title"]),
                    "<br>".join(places[:MAX_PLACES] + more)])
    return out


def _status(u: dict) -> str:
    bad = [name for name, k in (("スキャン", "last_scan_status"), ("照合", "last_match_status")) if u[k] == "failed"]
    return "・".join(bad) + "失敗" if bad else "ok"


def render(st: Store, host: str, now: dt.datetime, *, show_all: bool = False, unit: str | None = None,
           with_packages: bool = True) -> str:
    like = (unit or "*").replace("*", "%")
    rows = st.query("SELECT * FROM findings WHERE state='open' AND unit LIKE ?", (like,))
    rows.sort(key=lambda r: (policy.sort_key(r), r["key"]))
    units = [dict(u) for u in st.query("SELECT * FROM units WHERE id LIKE ? ORDER BY id", (like,))]
    run = st.query("SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1")
    active = [r for r in rows if _is_active(r)]
    shown = rows if show_all else [r for r in rows if _is_notify(r)]

    out = [f"# SBOM と脆弱性の一覧: {_code(host)}", "",
           f"- 作成: {fmt_utc(now)}",
           "- 最後の run: " + (f"{_time(run[0]['started'])} ({_text(run[0]['result'])})" if run else "-"),
           f"- trivy DB: {_time(st.get_meta('trivy_db_updated_at'))}"]
    if unit:
        out.append(f"- 対象の絞り込み: {_code(unit)}")

    out += ["", "## 概要", ""]
    counts = []
    for sev in [*SEVERITIES, None]:
        a = [r for r in active if sev is None or _severity(r) == sev]
        counts.append([sev or "計", len(a), sum(1 for r in a if r["fixed"]), sum(1 for r in a if r["kev"]),
                       sum(1 for r in a if _is_notify(r))])
    out += _table(["重大度", "未解消", "修正版あり", "KEV", "通知対象"], counts, 1)
    out += ["件数は検出の数 (同じ脆弱性でも場所ごとに数える)。"
            f"ノイズ・受容に分類した {len(rows) - len(active)} 件は含まない。", ""]

    out += [f"## 脆弱性 ({'未解消のすべて' if show_all else '通知対象'} {len(shown)} 件)", ""]
    if not show_all:
        out += ["通知条件を満たすものだけを載せている。すべて見るには `--all` を付ける。", ""]
    if not shown:
        out += ["該当なし", ""]
    for sev in SEVERITIES:
        part = [r for r in shown if _severity(r) == sev]
        if part:
            out += [f"### {sev} ({len(part)} 件)", ""]
            out += _table(["ID", "パッケージ", "現行の版", "修正版", "KEV / EPSS",
                           *(["分類"] if show_all else []), "概要", "場所"], _vuln_rows(part, show_all))

    out += [f"## SBOM ({len(units)} 対象)", ""]
    if not units:
        return "\n".join(out + ["該当なし", ""])
    table, details, empty = [], [], []
    for u in units:
        pkgs = None
        if u["sbom_path"]:
            try:
                pkgs = packages(u["sbom_path"])
            except (OSError, ValueError, AttributeError, KeyError, TypeError) as e:
                log.warning("SBOM を読めない: %s: %s", u["id"], e)
        n = "-" if not u["sbom_path"] else "読めない" if pkgs is None else len(pkgs)
        mine = [r for r in active if r["unit"] == u["id"]]
        if n == 0 and not mine and _status(u) == "ok":
            empty.append(_code(u["id"]))
            continue
        ts = u["last_scan_ts"]
        table.append([_code(u["id"]), _code(u["source"]),
                      fmt_utc(dt.datetime.fromtimestamp(int(ts), dt.timezone.utc)) if ts else "-",
                      _status(u), n, len(mine), sum(1 for r in mine if _is_notify(r))])
        if with_packages and pkgs:
            details += [f"### {_code(u['id'])} ({len(pkgs)} パッケージ)", "",
                        "<details><summary>一覧を開く</summary>", "",
                        *_table(["パッケージ", "版", "種類"], [[_code(a), _code(b), _text(c)] for a, b, c in pkgs]),
                        "</details>", ""]
    if table:
        out += _table(["対象", "スキャン元", "SBOM の作成", "状態", "パッケージ", "未解消", "通知対象"], table, 4)
    if empty:
        out += [f"パッケージが見つからなかった対象 ({len(empty)}): {', '.join(empty)}", ""]
    return "\n".join(out + details)
