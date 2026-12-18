"""Test credential handling and WAN service reconciliation without a live uplink."""
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

helper = runpy.run_path("image/mkosi.extra/usr/libexec/gardenwall-access")
apply = helper["apply"]
update = helper["update_dns"]


class Services(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.run = Mock()
        self.secret = Mock(return_value='sensitive "password"')
        mock = patch.dict(apply.__globals__, STATE=self.state, NETWORK=self.state,
                          run=self.run, secret=self.secret)
        mock.start()
        self.addCleanup(mock.stop)
        self.cfg = {"access": {}, "devices": {"wan": "lo"}}

    def test_ppp(self):
        self.cfg["access"]["pppoe"] = {"interface": "wan", "username": "acct", "password": "isp"}
        apply("check", self.cfg)
        self.assertFalse(list(self.state.iterdir()))
        self.assertTrue(apply("sync", self.cfg)["ppp"])
        self.assertFalse(apply("sync", self.cfg)["ppp"])
        path = self.state / "ppp"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn("nic-lo", path.read_text())
        self.assertIn("ifname gwppp0", path.read_text())
        self.assertNotIn("sensitive", str(self.run.call_args_list))
        self.cfg["access"] = None
        apply("prepare", self.cfg)
        self.assertFalse(path.exists())
        self.run.assert_not_called()
        self.assertRaises(ValueError, helper["ppp_options"], {"username": "a"}, "lo", "x\nnoauth")

    def test_dynamic_dns(self):
        self.cfg["access"]["ddns"] = {"interface": "wan", "hostname": "gw.example.net",
                                     "zone": "example.net", "server": "192.0.2.5", "ttl": 300, "key": "tsig"}
        apply("sync", self.cfg)
        for address in ["192.0.2.1", "192.0.2.1", "192.0.2.2"]:
            update(address)
        calls = [c for c in self.run.call_args_list if c.args[0] == "nsupdate"]
        self.assertEqual(len(calls), 2)
        self.assertIn("-k", calls[0].args)
        self.assertIn("update add gw.example.net. 300 A 192.0.2.2", calls[1].kwargs["input"])
        self.assertNotIn("sensitive", str(calls))

    def test_cake(self):
        self.cfg["access"]["sqm"] = {"interface": "wan", "uploadKbps": 1234, "downloadKbps": 5678}
        apply("sync", self.cfg)
        calls = str(self.run.call_args_list)
        self.assertIn("1234kbit", calls)
        self.assertIn("5678kbit", calls)
        self.assertIn("mirred", calls)
        self.run.reset_mock()
        apply("sync", self.cfg)
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
