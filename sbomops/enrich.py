"""KEV (CISA) と EPSS (FIRST) を取得してキャッシュする。取得に失敗したら前回のキャッシュを使う。"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import os
import time
import urllib.request

from .util import atomic_write, log, parse_duration

UA = "sbomops/1.0"


MAX_FEED = 64 << 20
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _read(f, limit=MAX_FEED):
    data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("フィードが大きすぎる")
    return data


def _kev(data):
    doc = json.loads(data)
    rows = doc["vulnerabilities"]
    if not isinstance(rows, list) or not rows or doc.get("count", len(rows)) != len(rows):
        raise ValueError("KEV 件数が不正")
    ids = {row["cveID"] for row in rows}
    if not all(CVE.fullmatch(key) for key in ids):
        raise ValueError("KEV ID が不正")
    return ids


def _epss(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
        lines = io.StringIO(_read(f, 128 << 20).decode())
    scores = {}
    for row in csv.DictReader(line for line in lines if not line.startswith("#")):
        score = float(row["epss"])
        if not CVE.fullmatch(row["cve"]) or not 0 <= score <= 1:
            raise ValueError("EPSS が不正")
        scores[row["cve"]] = score
    if not scores:
        raise ValueError("EPSS が空")
    return scores


def _fetch(name, url, path, max_age, parse, warnings):
    cached = None
    try:
        with open(path, "rb") as f:
            modified = os.fstat(f.fileno()).st_mtime
            age = time.time() - modified
            if 0 <= age < max_age + 86400:
                cached = parse(_read(f))
                if age < max_age:
                    return cached
    except FileNotFoundError:
        pass
    except Exception:
        log.warning("%s キャッシュを読めない", name)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = _read(r)
        result = parse(data)
        atomic_write(path, data, 0o644)
        return result
    except Exception:
        if cached is not None and 0 <= time.time() - modified < max_age + 86400:
            warnings.append(f"{name} 更新失敗 (前回のキャッシュを使用)")
        else:
            cached = None
            warnings.append(f"{name} 更新失敗 (利用可能なデータなし)")
        log.warning("%s", warnings[-1])
        return cached


class Enricher:
    def __init__(self, cfg: dict, data_dir: str):
        e = cfg["enrich"]
        d = os.path.join(data_dir, "feeds")
        age = parse_duration(e["refresh"]) or 43200
        self.kev: set[str] = set()
        self.epss: dict[str, float] = {}
        self.warnings: list[str] = []
        if e.get("kev"):
            self.kev = _fetch("KEV", e["kev_url"], os.path.join(d, "kev.json"), age,
                              _kev, self.warnings) or set()
        if e.get("epss"):
            self.epss = _fetch("EPSS", e["epss_url"], os.path.join(d, "epss.csv.gz"), age,
                               _epss, self.warnings) or {}
        log.info("enrich: KEV %d 件, EPSS %d 件", len(self.kev), len(self.epss))

    def apply(self, rec: dict) -> None:
        ids = [rec["vuln_id"]] + rec.pop("_aliases", [])
        rec["kev"] = int(any(i in self.kev for i in ids))
        scores = [self.epss[i] for i in ids if i in self.epss]
        rec["epss"] = max(scores) if scores else None

