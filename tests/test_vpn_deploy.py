"""Offline installer input and Compose checks; no live host operations."""
import importlib.machinery
import importlib.util
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

loader = importlib.machinery.SourceFileLoader("vpn_deploy", str(
    Path(__file__).resolve().parents[1] / "tools/vpn-deploy"))
spec = importlib.util.spec_from_loader(loader.name, loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)


class Installer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "xray"
        self.d = types.SimpleNamespace(ROOT=self.root,
            BASE=self.root / ".mosdns-deploy", XRAY="pinned-xray",
            LABEL="managed", UNIT_PATH=self.root.parent / "test.service",
            run=Mock())
        self.cfg = {"inbounds": [{"tag": "vless-in", "protocol": "vless",
            "port": 8443, "streamSettings": {"network": "xhttp", "security": "reality"},
            "settings": {"clients": [{"email": "test"}]}}],
            "api": {"tag": "api", "listen": "127.0.0.1:10085",
                    "services": ["HandlerService"]}}

    def test_base_config(self):
        self.assertIs(m.base_config(self.cfg), self.cfg["inbounds"][0])

    def test_remote_management_refused(self):
        self.cfg["api"]["listen"] = "0.0.0.0:10085"
        with self.assertRaisesRegex(RuntimeError, "loopback management"):
            m.base_config(self.cfg)

    def test_remote_api_with_loopback_inbound_refused(self):
        self.cfg["api"]["listen"] = "0.0.0.0:10085"
        self.cfg["inbounds"].append({"tag": "api", "listen": "127.0.0.1", "port": 10085})
        with self.assertRaisesRegex(RuntimeError, "loopback management"):
            m.base_config(self.cfg)

    def test_nonloopback_secondary_refused(self):
        self.cfg["inbounds"].append({"tag": "other", "listen": "0.0.0.0"})
        with self.assertRaisesRegex(RuntimeError, "secondary inbounds"):
            m.base_config(self.cfg)

    def test_duplicate_clients_refused(self):
        self.cfg["inbounds"][0]["settings"]["clients"].append({"email": "test"})
        with self.assertRaisesRegex(RuntimeError, "duplicate client"):
            m.base_config(self.cfg)

    def test_compose_roles(self):
        for gateway in (False, True):
            with self.subTest(gateway=gateway):
                svc = m.compose_config(self.d, "127.0.0.1", 8443, gateway)["services"]["xray"]
                self.assertEqual(svc["restart"], "no" if gateway else "unless-stopped")
                self.assertEqual(svc["ports"], ["127.0.0.1:8443:8443/tcp"])
                self.assertTrue(all(v["read_only"] for v in svc["volumes"]))
                self.assertEqual(svc["volumes"][0]["source"], str(
                    self.d.BASE / "xray-config" if gateway else self.root / "config"))
                self.assertEqual(svc.get("labels"), {"managed": "production"} if gateway else None)

    def test_existing_layout_refused_before_docker(self):
        self.root.mkdir()
        with self.assertRaisesRegex(RuntimeError, "existing VPN layout"):
            m.preflight(self.d, False, [])
        self.d.run.assert_not_called()

    def test_endpoint(self):
        self.assertEqual(str(m.endpoint("192.0.2.1", 443)), "192.0.2.1")
        for addr, port in (("0.0.0.0", 443), ("224.0.0.1", 443),
                           ("192.0.2.1", 0), ("192.0.2.1", 65536)):
            with self.subTest(addr=addr, port=port), self.assertRaises(RuntimeError):
                m.endpoint(addr, port)

    def test_unsupported_host_rejected(self):
        with patch.object(m.platform, "freedesktop_os_release",
                          return_value={"ID": "debian", "VERSION_ID": "12"}):
            with self.assertRaisesRegex(RuntimeError, "supported environment"):
                m.host_environment(self.d, False, None, 443)
        self.d.run.assert_not_called()

    def test_missing_host_tools_rejected(self):
        with patch.object(m.platform, "freedesktop_os_release",
                          return_value={"ID": "ubuntu", "VERSION_ID": "26.04"}), \
                patch.object(m.platform, "system", return_value="Linux"), \
                patch.object(m.platform, "machine", return_value="x86_64"), \
                patch.object(m.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "missing host dependencies"):
                m.host_environment(self.d, True, None, 443)
        self.d.run.assert_not_called()

    def test_private_file_modes(self):
        p = self.root.parent / "identity"
        p.write_text("synthetic")
        p.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "root-owned regular file"):
            m.private_file(p)
        p.chmod(0o600)
        # Test permissions independently of the test runner's actual UID.
        st = p.stat()
        with patch.object(m.Path, "stat", return_value=types.SimpleNamespace(
                st_mode=st.st_mode, st_uid=0)):
            self.assertEqual(m.private_file(p), "synthetic")


if __name__ == "__main__":
    unittest.main()
