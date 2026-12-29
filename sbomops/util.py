"""小さな共通関数 (期間・サイズの解析、原子的な書き込み、ログ)"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import os
import re
import tempfile
import time
import zoneinfo

log = logging.getLogger("sbomops")

_DUR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw]?)\s*$")
_DUR_UNIT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}


def parse_duration(v) -> int:
    """'90m' '6h' '1d' '2w' や数値 (秒) を秒数にする。0 / None / 'off' は 0。"""
    if v in (None, "", 0, "0", "off", False):
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    m = _DUR.match(str(v))
    if not m:
        raise ValueError(f"期間の書式が不正: {v!r} (例: 30m, 6h, 1d, 2w)")
    return int(float(m.group(1)) * _DUR_UNIT[m.group(2)])


_SIZE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([KMGT]?)i?B?\s*$", re.I)


def parse_size(v) -> int:
    """'4G' '512M' や数値 (バイト) をバイト数にする。0 / None は 0 (無制限)。"""
    if v in (None, "", 0, "0", "off", False):
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    m = _SIZE.match(str(v))
    if not m:
        raise ValueError(f"サイズの書式が不正: {v!r} (例: 512M, 4G)")
    return int(float(m.group(1)) * 1024 ** "_KMGT".index(m.group(2).upper() or "_"))


def fmt_duration(sec: float) -> str:
    sec = int(sec)
    if sec >= 86400 and sec % 86400 == 0:
        return f"{sec // 86400}d"
    if sec < 120:
        return f"{sec}s"
    if sec < 7200:
        return f"{sec // 60}m"
    if sec < 2 * 86400:
        return f"{sec / 3600:.1f}h"
    return f"{sec / 86400:.1f}d"


def set_timezone(name) -> None:
    """このプロセスの時刻と日付の表示を name (IANA のタイムゾーン名) にする。状態 DB の時刻は UTC のまま"""
    try:
        if not isinstance(name, str):
            raise ValueError
        zoneinfo.ZoneInfo(name)      # tzset は知らない名前を黙って UTC として扱うので、先に確かめる
    except (ValueError, KeyError, OSError):
        raise ValueError(f"timezone を読めない: {name!r} (例: Asia/Tokyo, UTC。正しい名前なら tzdata を入れる)") from None
    os.environ["TZ"] = name
    time.tzset()


def with_utc(utc: str, local: str, tzname: str) -> str:
    """UTC と設定のタイムゾーンの表示を並べる。設定が UTC なら 1 つだけ"""
    return f"{utc} UTC" + ("" if tzname == "UTC" else f" ({local} {tzname})")


def fmt_ts(s) -> str:
    """時刻 (2026-12-15T13:08:55.247745082Z) を UTC と設定のタイムゾーンの分までにする。読めなければそのまま返す"""
    if not s or not isinstance(s, str):
        return "?"
    try:
        # 小数秒は桁数によって Python 3.9 が読めない。分までしか出さないので捨てる
        t = parse_iso(re.sub(r"\.\d+", "", s)).astimezone(dt.timezone.utc)
        loc = t.astimezone()
    except (ValueError, OverflowError):
        return s
    return with_utc(*(x.replace(tzinfo=None).isoformat(" ", "minutes") for x in (t, loc)), loc.tzname())


def fmt_span(start: float, end: float) -> str:
    """開始〜終了の時刻 (エポック秒) を UTC と設定のタイムゾーンで出す"""
    utc, local = ("〜".join(time.strftime("%H:%M:%S", f(t)) for t in (start, end)) for f in (time.gmtime, time.localtime))
    return with_utc(utc, local, time.localtime(start).tm_zone)


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


def parse_iso(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    # Python 3.9 の fromisoformat は "Z" と 7 桁以上の小数秒 (trivy はナノ秒) を読めない
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.strip().replace("Z", "+00:00"))
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def atomic_write(path: str, data: bytes | str, mode: int = 0o640) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def safe_name(s: str) -> str:
    """ファイル名に使える形にする"""
    return re.sub(r"[^A-Za-z0-9._@+-]+", "_", s).strip("_") or "_"


def _hashed_name(s: str) -> str:
    return f"{safe_name(s)}-{hashlib.sha256(os.fsencode(s)).hexdigest()[:8]}"


def unique_name(s: str) -> str:
    """safe_name と同じ。ただし ASCII 以外は捨てられて区別できなくなるので、含むときは元の名前のハッシュを付ける"""
    return safe_name(s) if s.isascii() else _hashed_name(s)


def unique_names(names: list[str]) -> list[str]:
    """names を、違う名前どうしが重ならない形にする。ASCII だけの名前は、重なったとき (a b と a_b など) だけハッシュを付ける"""
    users: dict[str, set[str]] = {}
    for s in names:
        users.setdefault(unique_name(s), set()).add(s)
    return [_hashed_name(s) if len(users[unique_name(s)]) > 1 else unique_name(s) for s in names]


def strip_urls(s: str) -> str:
    """URL の :// より後ろを伏せる (認証情報やトークンを含むことがある)"""
    return re.sub(r"://[^ \t\r\n]+", "://***", s)


def hide_url(s: str, url: str) -> str:
    """s から秘密の url を伏せる。スキームのない形やパスだけの形も伏せる"""
    tail = url.split("://", 1)[-1]
    path = tail[tail.find("/"):] if "/" in tail else ""
    for x in (url, tail, path):
        if len(x) > 1:
            s = s.replace(x, "***")
    return strip_urls(s)


def setup_logging(verbose: bool = False, logfile: str | None = None) -> None:
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    root = logging.getLogger("sbomops")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.handlers.clear()
    h = logging.StreamHandler()
    h.setFormatter(fmt)
    root.addHandler(h)
    if logfile:
        os.makedirs(os.path.dirname(logfile), exist_ok=True)
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)


def load_env_file(path: str) -> None:
    """KEY=VALUE 形式のファイルを読み、未設定の環境変数だけを埋める (systemd の EnvironmentFile 互換)"""
    if not path or not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            os.environ.setdefault(k, v)
