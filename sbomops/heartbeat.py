"""run の完了を外の死活監視に知らせる (docs/adr/0021)。

Slack の通知は「何もない日は送らない」ので、通知が来ないことだけでは
「指摘がなかった」と「ジョブが止まった」を見分けられない。完了のたびに ping を送り、
ping が来なくなったことを外の死活監視 (healthchecks.io 互換) に見張らせる。
"""
from __future__ import annotations

import os
import urllib.request

from .util import hide_url, log


def _get(url: str, timeout: int) -> int:
    """url に GET して HTTP の状態コードを返す (テストで差し替える)"""
    req = urllib.request.Request(url, headers={"User-Agent": "sbomops-heartbeat"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def ping(cfg: dict, ok: bool) -> None:
    """成功なら <url>、失敗なら <url>/fail に送る。送れなくても run の結果は変えない"""
    hb = cfg["notify"].get("heartbeat") or {}
    if not hb.get("enabled"):
        return
    env = hb.get("url_env") or "SBOMOPS_HEARTBEAT_URL"
    base = os.environ.get(env, "").strip()
    if not base:
        log.warning("heartbeat の URL がない (環境変数 %s)", env)
        return
    if not base.startswith(("https://", "http://")):
        log.warning("heartbeat の URL が http(s) でない (環境変数 %s)", env)
        return
    url = base.rstrip("/") + ("" if ok else "/fail")
    kind = "成功" if ok else "失敗"
    try:
        status = _get(url, int(hb.get("timeout") or 10))
    except Exception as e:  # noqa: BLE001
        log.warning("heartbeat (%s) を送れない: %s", kind, hide_url(str(e), base))
        return
    if status // 100 != 2:
        log.warning("heartbeat (%s) の応答: %s", kind, status)
        return
    log.info("heartbeat 送信 (%s)", kind)
