"""run の完了を外の死活監視に知らせる (docs/adr/0021)。

Slack の通知は「何もない日は送らない」設定にできるので、通知が来ないことだけでは
「指摘がなかった」と「ジョブが止まった」を見分けられない。完了のたびに ping を送り、
ping が来なくなったことを外の死活監視 (healthchecks.io 互換) に見張らせる。
"""
from __future__ import annotations

import os
import urllib.request
from urllib.parse import urlsplit, urlunsplit

from .util import hide_url, log


def _get(url: str, timeout: int) -> int:
    """url に GET して HTTP の状態コードを返す (テストで差し替える)"""
    req = urllib.request.Request(url, headers={"User-Agent": "sbomops-heartbeat"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def ping_url(base: str, ok: bool) -> str | None:
    """送り先の URL。成功は base のまま、失敗はパスの末尾に /fail を足す (クエリは残す)。
    http(s) で送り先のホストがない URL は None"""
    try:
        u = urlsplit(base)
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "https") or not u.netloc:
        return None
    if ok:
        return base
    return urlunsplit(u._replace(path=u.path.rstrip("/") + "/fail"))


def ping(cfg: dict, ok: bool) -> None:
    """run の成否を送る。送れなくても run の結果は変えない"""
    hb = cfg["notify"]["heartbeat"]   # 型は config.validate で確かめてある
    if not hb["enabled"]:
        return
    env = hb["url_env"]
    base = os.environ.get(env, "").strip()
    if not base:
        log.warning("heartbeat の URL がない (環境変数 %s)", env)
        return
    url = ping_url(base, ok)
    if url is None:
        log.warning("heartbeat の URL が http(s) でない (環境変数 %s)", env)
        return
    kind = "成功" if ok else "失敗"
    try:
        status = _get(url, hb["timeout"])
    except Exception as e:  # noqa: BLE001
        # 失敗の送り先は base を含むとは限らない (クエリの前に /fail が入る) ので、両方を伏せる
        log.warning("heartbeat (%s) を送れない: %s", kind, hide_url(hide_url(str(e), url), base))
        return
    if status // 100 != 2:
        log.warning("heartbeat (%s) の応答: %s", kind, status)
        return
    log.info("heartbeat 送信 (%s)", kind)
