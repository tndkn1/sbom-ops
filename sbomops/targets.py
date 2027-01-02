"""スキャン対象の展開 (path_glob / running-images を具体的な単位に分ける) と実行周期の判定"""
from __future__ import annotations

from collections import Counter
import fnmatch
import glob
import os
import re
from dataclasses import dataclass, field

from . import host
from .util import parse_duration, parse_size, strip_urls, unique_name, unique_names, log


ID_COLLISION = "対象 ID が重複"


@dataclass
class Unit:
    """1回の syft 実行に対応する単位"""
    id: str                 # 状態DB・ファイル名に使う一意な名前
    group: str              # 設定上の target id
    type: str               # os-packages | dir | image
    source: str             # syft に渡すソース (dir:/usr/local, docker:nginx:1 など)
    root: str               # location を絶対パスに直すための基点 (dir 以外は "")
    every: int
    max_runtime: int
    mem_max: int
    syft_args: list = field(default_factory=list)
    digest: str = ""        # イメージの場合の ID (変わったら作り直す)


def _excludes(root: str, patterns: list[str]) -> list[str]:
    """除外を syft の書式 (./rel/** など、単位の root からの相対) にする。

    - ./ で始まるもの: root からの相対。そのまま
    - ** で始まるもの: root の下のどこでも。そのまま渡し、加えて root の末尾がパターンの先頭に当たる分も足す
      (**/.codex/.tmp/** は root が ~/.codex の単位では ./.tmp/** になる。syft は ** も root の下に付けて比べるため)
    - / で始まるもの: ホスト上の絶対パス (glob 可)。root の下に当たる部分を相対にする。root の外と、
      root そのもの・その上を指すものは捨てる (単位ごと外すのは skip)
    - それ以外: root からの相対 (./ を付ける)
    glob の文字を含まない結果には /** を付けて、その下をまとめて外す"""
    out = []
    root = root.rstrip("/") or "/"
    rsegs = [x for x in root.split("/") if x]
    for p in patterns:
        if p.startswith("./"):
            out.append(p)
            continue
        if p.startswith("**"):
            out.append(p)
            if p.startswith("**/"):         # **.bak/... のような要素の一部の ** は root と突き合わせない
                out += [_rel(r) for r in _tail_matches(rsegs, p)]
            continue
        if not p.startswith("/"):
            out.append("./" + p)
            continue
        if root == "/":
            rel = p.lstrip("/")
        elif p == root or p.startswith(root + "/"):
            rel = p[len(root) + 1:]
        elif _GLOB.search(p):
            rel, at = _under(rsegs, [x for x in p.split("/") if x])
            if rel and at is not None:
                # /home/**/.codex/.tmp/** を root ~/.codex で: ** が root の途中から受けるので、直下の ./.tmp/** も足す
                out.append(_rel(rel))
                out += [_rel(r) for r in _tail_matches(rsegs[at:], rel)]
                continue
        else:
            continue
        if rel:
            out.append(_rel(rel))
    return out


_GLOB = re.compile(r"[*?\[]")


def _rel(rel: str) -> str:
    return f"./{rel}" if _GLOB.search(rel) else f"./{rel}/**"


def _under(rsegs: list[str], psegs: list[str]) -> tuple[str, int | None]:
    """絶対パスの glob (要素に分けたもの) のうち、root より下に当たる部分と、それが root の途中の ** から
    始まるときはその位置 (root の要素の番号) を返す。当たらなければ空"""
    for i, r in enumerate(rsegs):
        if i >= len(psegs):
            return "", None                 # root の上を指す
        if psegs[i] == "**":
            return "/".join(psegs[i:]), i    # ここから下はどこでも
        if not fnmatch.fnmatchcase(r, psegs[i]):
            return "", None
    return "/".join(psegs[len(rsegs):]), None


def _tail_matches(rsegs: list[str], p: str) -> list[str]:
    """**/a/b/... の a/b/... の先頭が root の末尾の要素に当たるとき、その続き (root からの相対) を返す"""
    if not p.startswith("**/"):
        return []
    psegs = [x for x in p.split("/") if x][1:]
    out = []
    for k in range(1, min(len(rsegs), len(psegs) - 1) + 1):
        if "**" in psegs[:k]:
            break
        if all(fnmatch.fnmatchcase(r, s) for r, s in zip(rsegs[-k:], psegs[:k])):
            out.append("/".join(psegs[k:]))
    return out


def expand(cfg: dict, with_images: bool = True,
           skipped: list | None = None) -> tuple[list[Unit], set[str]]:
    """(単位の一覧, 展開に失敗した target id) を返す。失敗した target の既存の単位は解消扱いにしない。
    skipped を渡すと、調査対象から外したものを (名前, 理由) で追加する"""
    skipped = [] if skipped is None else skipped
    from .config import SYSTEM_EXCLUDES, TOOL_CACHE_EXCLUDES
    res = cfg["resources"]
    units: list[Unit] = []
    failed: set[str] = set()
    for t in cfg["targets"]:
        if not t.get("enabled", True):
            skipped.append((t["id"], "無効 (enabled: false)"))
            continue
        every = parse_duration(t["every"])
        maxrt = parse_duration(t["max_runtime"])
        mem = parse_size(t["mem_max"] or res["mem_max"])
        args = list(t.get("syft_args") or [])
        tp = t["type"]
        if tp == "os-packages":
            # パッケージ DB と os-release だけを一時ディレクトリに写してから読む (scan.py)。
            # dir:/ を歩くとデータ領域の大きいホストで遅くなるため
            root = t.get("path") or "/"
            a = ["--override-default-catalogers", "os",
                 "--select-catalogers", "-rpm-archive-cataloger,-deb-archive-cataloger"]
            units.append(Unit(t["id"], t["id"], tp, f"dir:{root}", root, every, maxrt, mem, a + args))
        elif tp == "dir":
            paths = []
            if t.get("path"):
                paths += [t["path"]] if isinstance(t["path"], str) else list(t["path"])
            for g in ([t["path_glob"]] if isinstance(t.get("path_glob"), str) else t.get("path_glob") or []):
                # host_root の下を探し、ホスト上のパスに戻す
                paths += sorted(host.unhpath(p.rstrip("/")) for p in glob.glob(host.hpath(g)) if os.path.isdir(p))
            skip = t.get("skip") or []
            for p in paths:
                if any(fnmatch.fnmatch(p, s) for s in skip):
                    skipped.append((f"{t['id']}: {p}", "skip に一致"))
            paths = [p for p in paths if not any(fnmatch.fnmatch(p, s) for s in skip)]
            multi = bool(t.get("path_glob")) or len(paths) > 1
            for p, name in zip(paths, unique_names([p.strip("/") for p in paths])):
                if not os.path.isdir(host.hpath(p)):
                    log.info("-- %s: %s がない (スキップ)", t["id"], p)
                    skipped.append((f"{t['id']}: {p}", "パスがない"))
                    continue
                uid = f"{t['id']}:{name}" if multi else t["id"]
                # 除外の順: target の exclude → 全体の exclude → ツールの置き場 → .git と sbomops 自身のデータ
                # (SBOM ファイルを syft の sbom-cataloger が読まないように) → root が / ならシステムの領域
                ex = list(t["exclude"]) + list(cfg["exclude"])
                if cfg["exclude_tool_caches"]:
                    ex += TOOL_CACHE_EXCLUDES
                ex += ["./**/.git/**", cfg["data_dir"]]
                if p.rstrip("/") in ("", "/"):
                    ex += SYSTEM_EXCLUDES
                units.append(Unit(uid, t["id"], tp, f"dir:{p}", p, every, maxrt, mem,
                                  _flag_ex(_excludes(p, ex)) + args))
        elif tp == "image":
            ref = t["ref"]
            schemes = ("docker", "podman", "containerd", "registry", "oci-archive", "docker-archive", "oci-dir")
            src = ref if ref.split(":", 1)[0] in schemes else f"registry:{ref}"
            units.append(Unit(t["id"], t["id"], "image", src, "", every, maxrt, mem, args))
        elif tp == "running-images" and with_images:
            rt = t.get("runtime") or host.container_runtime()
            if not rt:
                log.warning("-- %s: docker / podman が使えない (スキップ)", t["id"])
                skipped.append((t["id"], "docker / podman が使えない"))
                failed.add(t["id"])
                continue
            try:
                imgs = host.running_images(rt)
            except Exception as e:  # noqa: BLE001
                log.warning("-- %s: %s", t["id"], strip_urls(str(e)))
                skipped.append((t["id"], "稼働中イメージを取得できない (詳細はログ)"))
                failed.add(t["id"])
                continue
            for (img, iid), name in zip(imgs, unique_names([i[0] for i in imgs])):
                units.append(Unit(f"{t['id']}:{name}", t["id"], "image", f"{rt}:{img}", "",
                                  every, maxrt, mem, args, digest=iid))
        elif tp == "running-images":
            failed.add(t["id"])
    # DB の ID と保存先 (unique_name) の両方を守る。ハッシュで区別しても重なるものは、どちらも更新しない。
    counts = Counter(unique_name(u.id) for u in units)
    valid = []
    for u in units:
        if counts[unique_name(u.id)] > 1:
            failed.add(u.group)
            skipped.append((u.id, ID_COLLISION))
            log.warning("対象 ID が重複: %s", u.id)
        else:
            valid.append(u)
    return valid, failed


def _flag_ex(ex: list[str]) -> list[str]:
    out = []
    for e in dict.fromkeys(ex):
        out += ["--exclude", e]
    return out


def same_source(u: Unit, state: dict) -> bool:
    """保存済み SBOM の生成元を確認する。単位 ID は別のパスにも割り当てられる。"""
    return (state.get("source") == u.source and state.get("type") == u.type
            and (state.get("digest") or "") == u.digest)


def due(units: list[Unit], state: dict[str, dict], now_ts: float, force: bool = False) -> list[Unit]:
    """作り直しが必要な単位を、期限切れの長いものから並べて返す"""
    scored = []
    for u in units:
        st = state.get(u.id) or {}
        last = st.get("last_scan_ts") or 0
        if force or not last or not st.get("sbom_path") or not os.path.exists(st["sbom_path"]):
            scored.append((float("inf"), u))
            continue
        if not same_source(u, st):
            scored.append((float("inf"), u))
            continue
        # 毎日同じ時刻に動かすので、周期の 1 時間手前を過ぎていれば対象にする
        over = now_ts - last - (u.every - 3600)
        if over >= 0:
            scored.append((over, u))
    scored.sort(key=lambda x: -x[0])
    return [u for _, u in scored]
