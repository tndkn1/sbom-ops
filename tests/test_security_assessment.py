import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbomops import assess


class AssessmentSecurity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)

    def test_launcher(self):
        (self.d / "sbomops.py").write_text("raise SystemExit(42)")
        launcher = Path(__file__).resolve().parents[1] / "bin/sbomops"
        self.assertEqual(subprocess.run([launcher, "--help"], cwd=self.d,
                                        capture_output=True, timeout=10).returncode, 0)

    @patch("os.geteuid", return_value=0)
    def test_runuser(self, _):
        cmd, _ = assess._run_as(["true"], "root")
        self.assertEqual(cmd[0], "/usr/sbin/runuser")

    def test_output(self):
        directory = os.open(self.d, os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        out = self.d / "out.txt"
        out.symlink_to("missing")
        with self.assertRaises(OSError):
            assess._read_output(directory, os.getuid())
        out.unlink()
        os.mkfifo(out)
        with self.assertRaises(ValueError):
            assess._read_output(directory, os.getuid())
        out.unlink()
        out.write_text("[]")
        self.assertEqual(assess._read_output(directory, os.getuid()), "[]")
