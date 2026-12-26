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
        self.assertEqual(targets.expand(dict(resources={}, data_dir="/data", targets=[target])), ([], {"app"}))
