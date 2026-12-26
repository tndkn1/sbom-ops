import gzip
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from sbomops import enrich


class FeedsSecurity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)

    def test_feed(self):
        p = self.d / "feeds/kev.json"
        p.parent.mkdir()
        old = b'{"vulnerabilities":[{"cveID":"CVE-2025-1234"}]}'
        p.write_bytes(old)
        cfg = dict(enrich=dict(refresh="1h", kev=True, kev_url="https://invalid"))
        with patch("urllib.request.urlopen") as req:
            req.return_value.__enter__.return_value.read.return_value = b"{}"
            for hours in (2, 100):
                os.utime(p, (0, time.time() - hours * 3600))
                en = enrich.Enricher(cfg, self.d)
                self.assertTrue(en.warnings)
                self.assertEqual(p.read_bytes(), old)
                self.assertEqual(bool(en.kev), hours == 2)

    def test_epss(self):
        raw = b"#date\ncve,epss,percentile\nCVE-2025-1234,0.8,0.9\n"
        self.assertEqual(enrich._epss(gzip.compress(raw)), {"CVE-2025-1234": 0.8})
        with self.assertRaises(ValueError):
            enrich._epss(gzip.compress(raw.replace(b"0.8", b"nan")))
