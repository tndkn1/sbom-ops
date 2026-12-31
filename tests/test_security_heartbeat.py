import os
import unittest
from unittest import mock

from sbomops import heartbeat

URL = "https://hc.example/ping/SECRET-uuid"


def cfg(**hb):
    return {"notify": {"heartbeat": {"enabled": True, "url_env": "SBOMOPS_HEARTBEAT_URL", "timeout": 10, **hb}}}


class HeartbeatSecurity(unittest.TestCase):
    def test_error_hides_url(self):
        err = OSError(f"connect to {URL}/fail refused (hc.example/ping/SECRET-uuid)")
        with mock.patch.dict(os.environ, {"SBOMOPS_HEARTBEAT_URL": URL}), \
                mock.patch("sbomops.heartbeat._get", side_effect=err), \
                self.assertLogs("sbomops", "WARNING") as logs:
            heartbeat.ping(cfg(), False)   # 例外を外に出さない
        self.assertNotIn("SECRET", "\n".join(logs.output))

    def test_status(self):
        with mock.patch.dict(os.environ, {"SBOMOPS_HEARTBEAT_URL": URL}), \
                mock.patch("sbomops.heartbeat._get", return_value=404), \
                self.assertLogs("sbomops", "WARNING") as logs:
            heartbeat.ping(cfg(), True)
        self.assertIn("404", "\n".join(logs.output))
        self.assertNotIn("SECRET", "\n".join(logs.output))

    def test_scheme(self):
        got = []
        with mock.patch.dict(os.environ, {"SBOMOPS_HEARTBEAT_URL": "file:///etc/passwd"}), \
                mock.patch("sbomops.heartbeat._get", lambda u, t: got.append(u) or 200), \
                self.assertLogs("sbomops", "WARNING"):
            heartbeat.ping(cfg(), True)
        self.assertEqual(got, [])

    def test_no_url(self):
        env = {k: v for k, v in os.environ.items() if k != "SBOMOPS_HEARTBEAT_URL"}
        with mock.patch.dict(os.environ, env, clear=True), self.assertLogs("sbomops", "WARNING"):
            heartbeat.ping(cfg(), True)
