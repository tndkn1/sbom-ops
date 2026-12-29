"""container/updater/update.sh を、偽の docker / curl で動かす (本物のコンテナには触れない)"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "container", "updater", "update.sh")
SHA = "a" * 40

DOCKER = r'''#!/usr/bin/env python3
import json, os, sys, time
P = os.environ["FAKE"] + "/state.json"
s = json.load(open(P))
a = sys.argv[1:]
s["calls"].append(a)
C, R = s["containers"], 0
def out(x): print(x)
if a[0] == "version": pass
elif a[:2] == ["container", "inspect"]:
    c = C.get(a[-1])
    if c is None: R = 1
    elif "-f" in a:
        f = a[a.index("-f") + 1]
        out(f.replace("{{.State.Running}}", str(c["running"]).lower()).replace("{{.RestartCount}}", str(c.get("restarts", 0)))
             .replace("{{.Image}}", c["image"]))
elif a[:2] == ["image", "inspect"]: out(s["revision"])
elif a[:2] == ["image", "rm"]: pass
elif a[0] == "exec": out("sbomops: %s (Go 版) / コミット abc" % C["sbomops"]["version"])
elif a[0] == "pull": R = s.get("pull_rc", 0)
elif a[0] == "top": out("tini\n" + s.get("top", ""))
elif a[0] == "run" and "--rm" in a: R = s.get("check_rc", 0)
elif a[0] == "run":
    R = s.get("run_rc", 0)
    v = a[-1].split(":")[-1]
    C["sbomops"] = {"running": R == 0 and not s.get("crash"), "version": s.get("reports", v), "image": "img-" + v}
elif a[0] == "logs": out("https://hooks.example/DUMMYSECRET\nsbomops: %s (Go 版)" % C[a[-1]]["version"])
elif a[0] == "stop":
    C[a[-1]]["running"] = False
elif a[0] == "start": C[a[-1]]["running"] = True
elif a[0] == "rename": C[a[2]] = C.pop(a[1])
elif a[0] == "rm": R = 0 if C.pop(a[-1], None) else 1
else: sys.exit("fake docker: " + repr(a))
json.dump(s, open(P, "w"))
sys.exit(R)
'''

CURL = r'''#!/usr/bin/env python3
import json, os, sys
s = json.load(open(os.environ["FAKE"] + "/state.json"))
if s.get("curl_rc"): sys.exit(s["curl_rc"])
print(s["commit"] if "api.github.com" in sys.argv[-1] else s["url"], end="")
'''


@unittest.skipUnless(shutil.which("flock") and shutil.which("bash"), "bash と flock が要る")
class ContainerUpdateTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        for name, body in (("docker", DOCKER), ("curl", CURL)):
            p = os.path.join(self.d, "bin", name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(body.replace("/usr/bin/env python3", sys.executable, 1))
            os.chmod(p, 0o755)
        self.args("# コメント\n-e\nA=b c;$(touch pwned)\n\n--read-only\n")
        self.state = {"calls": [], "revision": SHA, "commit": SHA,
                      "url": "https://github.com/tndkn1/sbom-ops/releases/tag/v0.2.0",
                      "containers": {"sbomops": {"running": True, "version": "0.1.0", "image": "img-0.1.0"}}}

    def args(self, text):
        os.makedirs(os.path.join(self.d, "conf"), exist_ok=True)
        with open(os.path.join(self.d, "conf", "docker-args"), "w", encoding="utf-8") as f:
            f.write(text)

    def popen(self, *a, wait="0"):
        with open(os.path.join(self.d, "state.json"), "w") as f:
            json.dump(self.state, f)
        env = {**os.environ, "FAKE": self.d, "PATH": os.path.join(self.d, "bin") + ":" + os.environ["PATH"],
               "SBOMOPS_UPDATE_CONF": os.path.join(self.d, "conf"), "SBOMOPS_UPDATE_STATE": os.path.join(self.d, "st"),
               "SBOMOPS_UPDATE_WAIT": wait, "PYTHONIOENCODING": "utf-8"}
        return subprocess.Popen(["bash", SCRIPT, *a], env=env, cwd=self.d, text=True, encoding="utf-8",
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def load(self):
        with open(os.path.join(self.d, "state.json")) as f:
            self.state = json.load(f)

    def run_it(self, *a, rc=0):
        p = self.popen(*a)
        out = p.communicate(timeout=60)[0]
        self.load()
        self.assertEqual(p.returncode, rc, out)
        self.assertNotIn("DUMMYSECRET", out)
        return out

    def versions(self):
        return {k: (v["version"], v["running"]) for k, v in self.state["containers"].items()}

    def untouched(self):
        self.assertEqual(self.versions(), {"sbomops": ("0.1.0", True)})
        self.assertFalse([c for c in self.state["calls"] if c[0] in ("stop", "rename", "rm")])

    def test_update(self):
        self.state["containers"]["sbomops-rollback"] = {"running": False, "version": "0.0.9", "image": "img-0.0.9"}
        self.assertIn("0.1.0 → 0.2.0", self.run_it())
        self.assertEqual(self.versions(), {"sbomops": ("0.2.0", True), "sbomops-rollback": ("0.1.0", False)})
        run = [c for c in self.state["calls"] if c[0] == "run" and "-d" in c][0]
        self.assertEqual(run[run.index("-e"):], ["-e", "A=b c;$(touch pwned)", "--read-only", "-v",
                                                 "sbomops-data:/var/lib/sbomops", "ghcr.io/tndkn1/sbom-ops:0.2.0"])
        self.assertFalse(os.path.exists(os.path.join(self.d, "pwned")))
        self.assertIn(["image", "rm", "img-0.0.9"], self.state["calls"])
        self.state["calls"] = []
        self.assertIn("更新なし", self.run_it())                      # もう一度動かしても何もしない

    def test_not_newer(self):
        for cur in ("0.2.0", "0.10.0"):                               # 同じ版と、リリースより新しい版
            self.state["containers"]["sbomops"]["version"] = cur
            self.state["calls"] = []
            self.assertIn("更新なし", self.run_it())
            self.assertFalse([c for c in self.state["calls"] if c[0] in ("pull", "stop")])

    def test_check_changes_nothing(self):
        self.assertIn("更新あり", self.run_it("--check"))
        self.untouched()
        self.assertFalse([c for c in self.state["calls"] if c[0] == "pull"])

    def test_aborts_before_swap(self):
        for change in ({"curl_rc": 6}, {"url": "https://evil.example/releases/tag/v9.9.9"}, {"url": ""},
                       {"url": "https://github.com/tndkn1/sbom-ops/releases/tag/v0.2.0-rc1"},
                       {"pull_rc": 1}, {"revision": "b" * 40}, {"commit": "", "revision": ""}, {"check_rc": 2}):
            with self.subTest(change=change):
                keep = dict(self.state, calls=[])
                self.state.update(change)
                self.assertIn("コンテナは変えていない", self.run_it(rc=1))
                self.untouched()
                self.state = keep

    def test_bad_args_file(self):
        for text in ("", "-v\nsbomops-data:/var/lib/sbomops\n", "--mount\ntype=volume,src=x,dst=/var/lib/sbomops\n"):
            with self.subTest(text=text):
                self.args(text)
                self.run_it(rc=1)
                self.untouched()

    def test_busy_or_stopped(self):
        self.state["top"] = "/usr/local/bin/sbomops run"
        self.assertIn("次の機会", self.run_it())
        self.untouched()
        self.state["containers"]["sbomops"]["running"] = False
        self.assertIn("止めてある", self.run_it())
        self.assertEqual(self.versions(), {"sbomops": ("0.1.0", False)})

    def test_rollback(self):
        for change in ({"run_rc": 125}, {"crash": True}, {"reports": "0.1.9"}):
            with self.subTest(change=change):
                keep = json.loads(json.dumps(self.state))
                self.state.update(change)
                self.run_it("--retry", rc=1)
                self.assertEqual(self.versions(), {"sbomops": ("0.1.0", True)})
                self.state = keep
        # 失敗した版は繰り返さず、--retry なら試す
        self.state["calls"] = []
        self.assertIn("見送る", self.run_it())
        self.untouched()
        self.run_it("--retry")
        self.assertEqual(self.versions()["sbomops"], ("0.2.0", True))

    def test_recovers_interrupted_swap(self):
        self.state["containers"] = {"sbomops-rollback": {"running": False, "version": "0.2.0", "image": "img-0.2.0"}}
        self.run_it("--check")
        self.assertEqual(self.versions(), {"sbomops-rollback": ("0.2.0", False)})
        self.run_it()
        self.assertEqual(self.versions(), {"sbomops": ("0.2.0", True)})

    def test_terminated_during_swap(self):
        p = self.popen(wait="3")
        for _ in range(200):
            time.sleep(0.05)
            try:
                self.load()
            except ValueError:
                continue
            if "sbomops-rollback" in self.state["containers"] and "sbomops" in self.state["containers"]:
                break
        p.send_signal(signal.SIGTERM)
        out = p.communicate(timeout=60)[0]
        self.load()
        self.assertEqual(p.returncode, 1, out)
        self.assertEqual(self.versions(), {"sbomops": ("0.1.0", True)})
        self.assertFalse(os.path.exists(os.path.join(self.d, "st", "failed-version")))   # 中断は版の失敗ではない


if __name__ == "__main__":
    unittest.main()
