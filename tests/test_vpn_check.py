import importlib.machinery
import importlib.util
import tempfile
import unittest
from pathlib import Path

loader = importlib.machinery.SourceFileLoader("vpn_check", str(Path(__file__).resolve().parents[1] / "tools/vpn-check"))
spec = importlib.util.spec_from_loader(loader.name, loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)


class HealthChecks(unittest.TestCase):
    def test_layouts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            standalone = root / "xray-test/config/vless.json"
            standalone.parent.mkdir(parents=True)
            standalone.touch()
            self.assertEqual(m.layout(root)[:3], ("standalone", "xray-test", standalone))
            base = root / "xray/.mosdns-deploy"
            base.mkdir(parents=True)
            (base / "production.json").touch()
            legacy = base / "xray.json"
            legacy.touch()
            self.assertEqual(m.layout(root), ("gateway", "xray", legacy, base))
            legacy.unlink()
            current = base / "xray-config/vless.json"
            current.parent.mkdir()
            current.touch()
            self.assertEqual(m.layout(root), ("gateway", "xray", current, base))
            legacy.touch()
            with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                m.layout(root)

    def test_hardening(self):
        d = {"State": {"Running": True, "Pid": 42}, "Config": {"User": "65532:65532"},
             "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"], "RestartPolicy": {"Name": "no"}, "SecurityOpt": ["no-new-privileges:true"]}}
        m.hardening(d, 65532, "no")
        for key, value in (("Privileged", True), ("ReadonlyRootfs", False), ("CapAdd", ["NET_ADMIN"]), ("SecurityOpt", [])):
            with self.subTest(key=key):
                old = d["HostConfig"].get(key)
                d["HostConfig"][key] = value
                with self.assertRaises(RuntimeError):
                    m.hardening(d, 65532, "no")
                d["HostConfig"][key] = old

    def test_duplicate_users(self):
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            m.names([{"email": "test"}, {"email": "test"}])
        self.assertEqual(m.names([{"email": "test"}]), {"test"})

    def test_policy_alias(self):
        self.assertEqual(m.policy(["domain:рф", "domain:RU"]), {"domain:xn--p1ai", "domain:ru"})

    def test_guard_markers(self):
        obj = {"nftables": [{"rule": {"comment": v}} for v in m.GUARD]}
        self.assertTrue(m.guard_present(obj))
        obj["nftables"].reverse()
        self.assertFalse(m.guard_present(obj))


if __name__ == "__main__":
    unittest.main()
