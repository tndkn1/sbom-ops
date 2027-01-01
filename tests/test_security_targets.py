import tempfile
import unittest
from pathlib import Path

from sbomops import targets


class TargetsSecurity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)

    def test_collision(self):
        for name in ["app:x", "app_x"]:
            (self.d / name).mkdir()
        target = dict(id="app", type="dir", path_glob=str(self.d / "*"), every="1d",
                      max_runtime="1h", mem_max="1G", exclude=[])
        units, failed = targets.expand(dict(resources={}, data_dir="/data", exclude=[], exclude_tool_caches=True, targets=[target]))
        self.assertEqual((len({u.id for u in units}), failed), (2, set()))   # ハッシュで区別して両方調べる

    def test_collision_between_targets(self):
        """target の id どうしの保存名が重なるときは、どちらも更新しない"""
        ts = [dict(id=i, type="dir", path=str(self.d), every="1d", max_runtime="1h", mem_max="1G", exclude=[])
              for i in ("a:b", "a_b", "資料", "写真")]
        units, failed = targets.expand(dict(resources={}, data_dir="/data", exclude=[], exclude_tool_caches=True, targets=ts))
        self.assertEqual(([u.id for u in units], failed), (["資料", "写真"], {"a:b", "a_b"}))
