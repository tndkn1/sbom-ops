from __future__ import annotations

import datetime as dt
import http.server
import os
import sys
import tempfile
import threading
import time
import traceback
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sbomops import config, policy, targets  # noqa: E402
from sbomops.notify.base import Report  # noqa: E402
from sbomops.notify.slack import SlackNotifier  # noqa: E402
from sbomops.store import Store  # noqa: E402
from sbomops.util import parse_duration, parse_size  # noqa: E402


def row(**kw):
    r = {"key": "u|CVE-1|p|", "unit": "u", "vuln_id": "CVE-1", "pkg": "p", "pkg_type": "python-pkg",
         "version": "1.0", "fixed": "1.1", "vstatus": "fixed", "severity": "HIGH", "title": "",
         "url": "", "location": "", "purl": "pkg:pypi/p@1.0", "kev": 0, "epss": None,
         "class": "active", "eligible": 1, "state": "open", "first_seen": "2026-01-01",
         "last_notified": None}
    r.update(kw)
    return r


class UtilTest(unittest.TestCase):
    def test_duration(self):
        self.assertEqual(parse_duration("90m"), 5400)
        self.assertEqual(parse_duration("1d"), 86400)
        self.assertEqual(parse_duration(None), 0)
        with self.assertRaises(ValueError):
            parse_duration("1 day")

    def test_parse_iso(self):
        from sbomops.util import parse_iso
        t = parse_iso("2026-11-21T13:02:47.203212637Z")
        self.assertEqual((t.microsecond, t.utcoffset().total_seconds()), (203212, 0))

    def test_size(self):
        self.assertEqual(parse_size("4G"), 4 << 30)
        self.assertEqual(parse_size("512MiB"), 512 << 20)


class ConfigTest(unittest.TestCase):
    def test_validation(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"targets": [{"id": "a", "type": "dir"}, {"id": "a", "type": "nope"}],'
                    ' "notify": {"policy": {"repeat": "always"}}}')
        try:
            with self.assertRaises(config.ConfigError) as e:
                config.load(f.name)
            msg = str(e.exception)
            self.assertIn("path", msg)
            self.assertIn("重複", msg)
            self.assertIn("repeat", msg)
        finally:
            os.unlink(f.name)


class TargetsTest(unittest.TestCase):
    def test_excludes(self):
        self.assertEqual(targets._excludes("/", ["/proc", "/var/lib/docker"]),
                         ["./proc/**", "./var/lib/docker/**"])
        self.assertEqual(targets._excludes("/opt", ["/opt/big", "/usr", "./x/**", "*.iso"]),
                         ["./big/**", "./x/**", "./*.iso"])

    def test_expand_excludes_order_and_tool_caches(self):
        """target の exclude → 全体の exclude → ツールの置き場 → .git とデータ。exclude_tool_caches: false で外れる"""
        with tempfile.TemporaryDirectory() as d:
            codex = os.path.join(d, ".codex")
            os.mkdir(codex)

            def args(**kw):
                cfg = config._merge(config.DEFAULTS, dict(data_dir="/data", exclude=["/elsewhere/*/.codex/log"],
                                                          **kw))
                cfg["targets"] = [config._merge(config.TARGET_DEFAULTS, dict(
                    id="h", type="dir", path_glob=os.path.join(d, ".*"), exclude=["./sessions/**"]))]
                units, _ = targets.expand(cfg)
                return [a for a in units[0].syft_args if a != "--exclude"]

            self.assertEqual(args(), ["./sessions/**", "**/.codex/.tmp/**", "./.tmp/**",
                                      "**/.claude/plugins/marketplaces/**", "**/.claude/plugins/.trash/**",
                                      "./**/.git/**"])
            self.assertEqual(args(exclude_tool_caches=False), ["./sessions/**", "./**/.git/**"])

    def test_due(self):
        u = targets.Unit("a", "a", "dir", "dir:/x", "/x", 86400, 0, 0)
        with tempfile.NamedTemporaryFile() as f:
            now = time.time()
            fresh = {"a": {"source": u.source, "type": u.type, "last_scan_ts": now - 3600, "sbom_path": f.name}}
            old = {"a": {"source": u.source, "type": u.type, "last_scan_ts": now - 86400 + 1800, "sbom_path": f.name}}
            self.assertEqual(targets.due([u], fresh, now), [])
            self.assertEqual(targets.due([u], old, now), [u])      # 1 時間の余裕
            self.assertEqual(targets.due([u], fresh, now, force=True), [u])
            self.assertEqual(targets.due([u], {}, now), [u])


class PolicyTest(unittest.TestCase):
    pol = dict(config.DEFAULTS["notify"]["policy"])

    def test_eligible(self):
        self.assertTrue(policy.eligible(row(), self.pol))
        self.assertFalse(policy.eligible(row(severity="MEDIUM"), self.pol))
        self.assertFalse(policy.eligible(row(fixed=""), self.pol))
        self.assertTrue(policy.eligible(row(severity="LOW", fixed="", kev=1), self.pol))
        self.assertTrue(policy.eligible(row(severity="LOW", epss=0.9), self.pol))
        self.assertFalse(policy.eligible(row(vstatus="will_not_fix", kev=1), self.pol))

    def test_should_notify(self):
        now = dt.datetime(2026, 1, 10, 4, 30, tzinfo=dt.timezone.utc)
        y = (now - dt.timedelta(days=1, minutes=5)).isoformat()
        h = (now - dt.timedelta(hours=2)).isoformat()
        self.assertEqual(policy.should_notify(row(), self.pol, now), "new")
        self.assertEqual(policy.should_notify(row(last_notified=y), self.pol, now), "remind")
        self.assertIsNone(policy.should_notify(row(last_notified=h), self.pol, now))
        once = dict(self.pol, repeat="once")
        self.assertIsNone(policy.should_notify(row(last_notified=y), once, now))
        weekly = dict(self.pol, remind_every="7d")
        self.assertIsNone(policy.should_notify(row(last_notified=y), weekly, now))
        self.assertIsNone(policy.should_notify(row(state="resolved"), self.pol, now))
        self.assertIsNone(policy.should_notify(row(**{"class": "noise:old-kernel"}), self.pol, now))

    def test_old_kernel(self):
        cfg = config.load(None)
        with mock.patch("sbomops.host.running_kernel", return_value="7.0.0-44-generic"):
            c = policy.Classifier(cfg, dt.datetime.now(dt.timezone.utc).date())
        old = row(pkg="linux-image-7.0.0-38-generic", purl="pkg:deb/ubuntu/linux-image-7.0.0-38-generic@7.0.0-38.38")
        cur = row(pkg="linux-image-7.0.0-44-generic", purl="pkg:deb/ubuntu/linux-image-7.0.0-44-generic@7.0.0-44.44")
        rpm_old = row(pkg="kernel-core", version="5.14.0-427.el9", purl="pkg:rpm/rocky/kernel-core@5.14.0-427.el9")
        self.assertEqual(c.classify(old, "os-packages"), "noise:old-kernel")
        self.assertEqual(c.classify(cur, "os-packages"), "active")
        self.assertEqual(c.classify(rpm_old, "os-packages"), "noise:old-kernel")
        self.assertEqual(c.classify(old, "image"), "active")


class StoreTest(unittest.TestCase):
    def test_sync(self):
        with tempfile.TemporaryDirectory() as d:
            st = Store(os.path.join(d, "s.db"))
            a = {k: v for k, v in row().items() if k in ("key", "unit", "vuln_id", "pkg", "version", "severity")}
            new, res = st.sync_unit("u", [a], "2026-01-01")
            self.assertEqual((new, res), (["u|CVE-1|p|"], []))
            new, res = st.sync_unit("u", [a], "2026-01-02")
            self.assertEqual((new, res), ([], []))
            st.mark_notified(["u|CVE-1|p|"], "2026-01-02T00:00:00+00:00")
            new, res = st.sync_unit("u", [], "2026-01-03")
            self.assertEqual(res, ["u|CVE-1|p|"])
            # 再発したら新規扱い (通知済みも消える)
            new, _ = st.sync_unit("u", [a], "2026-01-05")
            self.assertEqual(new, ["u|CVE-1|p|"])
            r = st.get("u|CVE-1|p|")
            self.assertEqual((r["first_seen"], r["last_notified"]), ("2026-01-05", None))
            st.close()


class NormalizeTest(unittest.TestCase):
    def test_same_purl_in_multiple_binaries(self):
        """trivy が 1 件にまとめた同一 purl を、SBOM 上の全ての場所に展開する"""
        import json
        from sbomops import match
        comp = lambda pid, path: {"bom-ref": f"pkg:golang/x@v1?package-id={pid}", "name": "x",
                                  "purl": f"pkg:golang/x@v1?package-id={pid}",
                                  "properties": [{"name": "syft:location:0:path", "value": path}]}
        bom = {"components": [comp("a", "bin/one"), comp("b", "/bin/two"),
                              {"bom-ref": "deb1", "purl": "pkg:deb/ubuntu/libc6@2.39?arch=amd64",
                               "properties": [{"name": "syft:location:0:path", "value": "/var/lib/dpkg/status"}]}]}
        tr = {"Results": [{"Type": "gobinary", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "x", "InstalledVersion": "v1", "Severity": "HIGH",
             "PkgIdentifier": {"PURL": "pkg:golang/x@v1", "BOMRef": "pkg:golang/x@v1?package-id=b"}}]},
            {"Type": "ubuntu", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2", "PkgName": "libc6", "InstalledVersion": "2.39", "Severity": "LOW",
             "PkgIdentifier": {"PURL": "pkg:deb/ubuntu/libc6@2.39?arch=amd64", "BOMRef": "deb1"}}]}]}
        with tempfile.TemporaryDirectory() as d:
            sp, tp = os.path.join(d, "s.json"), os.path.join(d, "t.json")
            json.dump(bom, open(sp, "w"))
            json.dump(tr, open(tp, "w"))
            recs = match.normalize("u", "/usr", tp, sp)
        self.assertEqual(sorted(r["location"] for r in recs if r["vuln_id"] == "CVE-1"),
                         ["/usr/bin/one", "/usr/bin/two"])
        deb = [r for r in recs if r["vuln_id"] == "CVE-2"][0]
        self.assertEqual((deb["key"], deb["location"]), ("u|CVE-2|libc6|amd64", ""))


class RetentionTest(unittest.TestCase):
    def test_logs_and_results(self):
        from sbomops import pipeline
        with tempfile.TemporaryDirectory() as d:
            today = dt.date(2026, 3, 31)
            for day in ("2026-03-01", "2026-03-16", "2026-03-17", "2026-03-31"):
                os.makedirs(os.path.join(d, "results", day))
                os.makedirs(os.path.join(d, "logs"), exist_ok=True)
                open(os.path.join(d, "logs", f"run-{day}.log"), "w").close()
            open(os.path.join(d, "logs", "other.log"), "w").close()
            cfg = {"data_dir": d, "retention": {"results_days": 14, "logs_days": None}}
            pipeline.retention(cfg, today)
            self.assertEqual(sorted(os.listdir(os.path.join(d, "logs"))),
                             ["other.log", "run-2026-03-17.log", "run-2026-03-31.log"])
            self.assertEqual(sorted(os.listdir(os.path.join(d, "results"))), ["2026-03-17", "2026-03-31"])
            cfg["retention"]["logs_days"] = 30
            open(os.path.join(d, "logs", "run-2026-03-01.log"), "w").close()
            pipeline.retention(cfg, today)
            self.assertIn("run-2026-03-01.log", os.listdir(os.path.join(d, "logs")))   # 30 日以内


class SlackTest(unittest.TestCase):
    def test_render_limits(self):
        items = [(row(key=f"k{i}", vuln_id=f"CVE-{i}", pkg=f"p{i % 40}", location=f"/x/{i % 40}" * 20,
                      kev=int(i == 3)), "new") for i in range(400)]
        tm = [{"unit": f"u{i}", "syft": None, "syft_skip": "周期内",
               "trivy": {"start": 0, "end": 5, "sec": 5, "ok": True}} for i in range(100)]
        rp = Report(host="h", date="2026-01-01", items=items, warnings=["w"] * 30, open_counts={"HIGH": 400},
                    timings=tm, skipped=[("x", "skip に一致")] * 30)
        n = SlackNotifier({"mention": "<!here>", "mention_on": ["kev"]}, dict(config.DEFAULTS["notify"]["policy"]))
        p = n.render(rp)
        self.assertLessEqual(len(p["blocks"]), 50)
        for b in p["blocks"]:
            if b["type"] == "section":
                self.assertLessEqual(len(b["text"]["text"]), 3000)
        self.assertTrue(p["blocks"][1]["text"]["text"].startswith("<!here>"))

    def test_render_timings(self):
        tm = [{"unit": "os", "syft": {"start": 0, "end": 75, "sec": 75, "ok": True},
               "trivy": {"start": 80, "end": 83, "sec": 3, "ok": False}, "syft_skip": None},
              {"unit": "opt", "syft": None, "syft_skip": "周期内 (前回 11/20)", "trivy": None}]
        rp = Report(host="h", date="2026-01-01", timings=tm, skipped=[("off", "無効 (enabled: false)")])
        n = SlackNotifier({}, dict(config.DEFAULTS["notify"]["policy"]))
        text = "\n".join(b["text"]["text"] for b in n.render(rp)["blocks"] if b["type"] == "section")
        self.assertIn("*調査対象外*", text)
        self.assertIn("`off` 無効 (enabled: false)", text)
        self.assertRegex(text, r"\*調査時間\* \d\d:\d\d:\d\d〜\d\d:\d\d:\d\d UTC \(\d\d:\d\d:\d\d〜\d\d:\d\d:\d\d JST\) \(83s\) / 2 対象 \(syft 1 / trivy 1\)")
        self.assertRegex(text, r"`os`  syft \d\d:\d\d:\d\d〜\d\d:\d\d:\d\d UTC \(.*JST\) \(75s\) / :x: trivy .*\(3s\)")
        self.assertNotIn("`opt`", text)   # 失敗していない対象は個別に出さない

    def test_timings_do_not_grow_with_targets(self):
        """対象が増えても、調査時間の欄は長くならない (#13)"""
        ok = {"start": 0, "end": 5, "sec": 5, "ok": True}
        n = SlackNotifier({}, dict(config.DEFAULTS["notify"]["policy"]))
        for step, lines in ((ok, 1), (dict(ok, ok=False), 7), (None, 1)):
            tm = [{"unit": f"u{i}", "syft": step, "syft_skip": None, "trivy": None} for i in range(96)]
            last = n.render(Report(host="h", date="2026-01-01", timings=tm))["blocks"][-1]["text"]["text"]
            self.assertEqual(last.count("\n"), lines, last)

    def test_webhook_url_not_in_error(self):
        """送信の失敗はログに出るので、Webhook の URL (秘密) を例外の文に含めない"""
        path = "/services/T0/B0/DUMMYTOKEN"

        class Echo(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f"no route: {self.path}".encode())

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Echo)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        n = SlackNotifier({"webhook_env": "TEST_WEBHOOK"}, dict(config.DEFAULTS["notify"]["policy"]))
        for url, want in ((f"http://127.0.0.1:1{path}", "refused"),            # つながらない
                          (f"hooks.example{path}", "unknown url type"),        # スキームがない
                          (f"http://127.0.0.1:1{path} x", "control characters"),  # 空白が混じっている
                          (f"http://127.0.0.1:{srv.server_port}{path}", "Slack 応答: 200 no route")):
            with self.subTest(url=url), mock.patch.dict(os.environ, {"TEST_WEBHOOK": url}):
                with self.assertRaises(Exception) as cm:
                    n.send(Report(host="h", date="2026-01-01"))
                text = "".join(traceback.format_exception(None, cm.exception, cm.exception.__traceback__))   # log.exception でも出ないこと
                self.assertIn(want, text)
                self.assertNotIn("DUMMYTOKEN", text)


class PruneSbomTest(unittest.TestCase):
    def test_keeps_current(self):
        """今回の SBOM は、名前の時刻が古くても更新時刻が同じでも消さない。残りは更新時刻の新しい順に keep - 1 件"""
        from sbomops.scan import _prune
        cur, a, b = "20260101T120000.cdx.json", "20260101T130000.cdx.json", "20260101T140000.cdx.json"
        for mtimes, keep, want in (((1000, 1000, 1000), 1, [cur]), ((1000, 3000, 2000), 0, [cur]),
                                   ((1000, 3000, 2000), 2, [cur, a]), ((1000, 1000, 1000), 3, [cur, a, b])):
            with self.subTest(mtimes=mtimes, keep=keep), tempfile.TemporaryDirectory() as d:
                for name, t in zip((cur, a, b), mtimes):
                    with open(os.path.join(d, name), "w"):
                        pass
                    os.utime(os.path.join(d, name), (t, t))
                _prune(d, keep, os.path.join(d, cur))
                self.assertEqual(sorted(os.listdir(d)), want)


if __name__ == "__main__":
    unittest.main()
