"""Offline Gateway policy validation tests (Docker calls are mocked)."""
import importlib.util
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "deploy", Path(__file__).resolve().parents[1] / "production/ru-vpn-deploy.py")
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class GatewayPolicy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        base = root / ".mosdns-deploy"
        base.mkdir()
        (base / "xray-config").mkdir()
        self.base = base
        self.policy(["domain:ru", "domain:рф"], ["domain:ru", "domain:xn--p1ai"])
        source = Path(__file__).resolve().parents[1] / "poc/mosdns/config.yaml"
        with patch.object(deploy.os, "chown"):
            deploy.write(base / "mosdns.json", json.loads(source.read_text()), 0o640, 65532)
        self.svc = {
            "image": deploy.XRAY,
            "pull_policy": "never",
            "user": "65532:65532",
            "restart": "no",
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "container_name": "xray",
            "labels": {deploy.LABEL: "production"},
            "command": ["run", "-config", "/usr/local/etc/xray/vless.json"],
            "volumes": [
                {"type": "bind", "source": str(p), "target": t, "read_only": True}
                for p, t in [
                    (base / "xray-config", "/usr/local/etc/xray"),
                    (base / "empty", "/var/log/xray"),
                ]
            ],
        }
        def mock(name, **kwargs):
            p = patch.object(deploy, name, **kwargs)
            self.addCleanup(p.stop)
            return p.start()
        mock("ROOT", new=root)
        mock("BASE", new=base)
        mock("compose", side_effect=lambda *args: types.SimpleNamespace(
            stdout=json.dumps({"services": {"xray": self.svc}})))
        self.out = mock("out", return_value=deploy.PIN)
        self.run = mock("run")
        self.baseline = mock("baseline", side_effect=AssertionError(
            "must not read historical manifest"))

    def policy(self, xray, dns):
        (self.base / "xray-config/vless.json").write_text(json.dumps({
            "routing": {"rules": [{"outboundTag": "direct", "domain": xray}]}
        }))
        (self.base / "ru-domains.txt").write_text("\n".join(dns) + "\n")

    def test_no_manifest(self):
        deploy.validate_production()
        self.run.assert_called_once()
        self.baseline.assert_not_called()

    def test_matching_changed_policy(self):
        self.policy(["domain:ru", "domain:рф", "domain:example.net"],
                    ["domain:ru", "domain:xn--p1ai", "domain:example.net"])
        deploy.validate_production()

    def test_mismatch(self):
        self.policy(["domain:ru", "domain:рф"], ["domain:ru", "domain:example.net"])
        with self.assertRaisesRegex(RuntimeError, "policy mismatch"):
            deploy.validate_production()
        self.run.assert_not_called()

    def test_missing_required_suffix(self):
        self.policy(["domain:example.net"], ["domain:example.net"])
        with self.assertRaisesRegex(RuntimeError, "required direct suffixes"):
            deploy.validate_production()
        self.run.assert_not_called()

    def test_mosdns_pin(self):
        (self.base / "mosdns.json").write_text("{}\n")
        with self.assertRaisesRegex(RuntimeError, "static Mosdns"):
            deploy.validate_production()

    def test_unsafe_mount(self):
        self.svc["volumes"][0]["read_only"] = False
        with self.assertRaisesRegex(RuntimeError, "mounts"):
            deploy.validate_production()

    def test_privileged(self):
        self.svc["privileged"] = True
        with self.assertRaisesRegex(RuntimeError, "unsafe Xray"):
            deploy.validate_production()

    def test_missing_image(self):
        self.out.return_value = "wrong"
        with self.assertRaisesRegex(RuntimeError, "pin unavailable"):
            deploy.validate_production()

    def test_validation_failure(self):
        self.run.side_effect = RuntimeError("invalid Xray")
        with self.assertRaisesRegex(RuntimeError, "invalid Xray"):
            deploy.validate_production()

    def test_alias_and_case(self):
        self.assertEqual(deploy.domain_policy(
            ["domain:RU", "domain:рф", "domain:xn--p1ai"]),
            {"domain:ru", "domain:xn--p1ai"})

    def test_reject_unsupported(self):
        for value in ("regexp:.*", "full:example.com", "domain:bad value", None):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                deploy.domain_policy([value])


if __name__ == "__main__":
    unittest.main()
