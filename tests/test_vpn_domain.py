"""Offline tests: real temporary files, mocked Gateway lifecycle."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

path = Path(__file__).resolve().parents[1] / "tools/vpn-domain"
if not path.exists():
    path = Path(__file__).with_name("vpn-domain")
loader = importlib.machinery.SourceFileLoader("vpn_domain", str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)


class DomainOperations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        base = root / ".mosdns-deploy"
        self.config = base / "xray-config/vless.json"
        self.config.parent.mkdir(parents=True)
        self.domains = base / "ru-domains.txt"
        self.cfg = {"inbounds": [{"settings": {"clients": [{"email": "test", "id": "synthetic"}]}}],
                    "routing": {"rules": [
                        {"outboundTag": "blocked", "ip": ["geoip:private"]},
                        {"type": "field", "inboundTag": ["vless-in"], "outboundTag": "direct",
                         "domain": ["domain:ru", "domain:рф", "domain:xn--p1ai"]},
                        {"outboundTag": "nl-relay", "network": "tcp,udp"}]}}
        self.config.write_text(json.dumps(self.cfg))
        self.domains.write_text("domain:ru\ndomain:xn--p1ai\n")
        self.old = self.config.read_bytes(), self.domains.read_bytes()
        self.events = []
        self.state = "active"
        def run(*args, **kwargs):
            self.events.append(args[1])
            self.state = "inactive" if args[1] == "stop" else "active"
        def validate(config_path, domains_path):
            self.events.append("validate")
            m.policy(json.loads(config_path.read_text()), domains_path.read_text())
            self.assertEqual(self.old, (self.config.read_bytes(), self.domains.read_bytes()))
        self.d = types.SimpleNamespace(ROOT=root, BASE=base, UNIT="test.service",
            out=lambda *a: self.state, run=Mock(side_effect=run), lookup=lambda n: "",
            names=lambda mode: ("xray", "mosdns"), wait_pair=Mock(), validate_production=Mock(side_effect=validate))
        p = patch.object(m.os, "fchown")
        p.start()
        self.addCleanup(p.stop)

    def execute(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m.execute(self.d, *args)
        return out.getvalue()

    def test_list(self):
        self.assertEqual(self.execute("list"), "ru\nxn--p1ai\n")
        self.assertEqual(self.events, [])

    def test_add_and_remove_preserve_other_rules(self):
        output = self.execute("add", "Example.NET.")
        self.assertIn("VPN will be briefly unavailable", output)
        self.assertEqual(self.events, ["validate", "stop", "start"])
        cfg = json.loads(self.config.read_text())
        self.assertEqual(cfg["inbounds"], self.cfg["inbounds"])
        self.assertEqual(cfg["routing"]["rules"][::2], self.cfg["routing"]["rules"][::2])
        self.assertIn("domain:example.net", self.domains.read_text())
        self.old = self.config.read_bytes(), self.domains.read_bytes()
        self.execute("remove", "example.net")
        self.assertNotIn("example.net", self.domains.read_text())
        self.assertEqual(json.loads(self.config.read_text()), self.cfg)

    def test_cli_no_confirmation_flag(self):
        with patch.object(m.os, "geteuid", return_value=0), \
                patch.object(m.sys, "argv", ["vpn-domain", "add", "example.net"]), \
                patch.object(m.Path, "is_file", return_value=True), \
                patch.object(m.importlib.util, "spec_from_file_location") as spec, \
                patch.object(m.importlib.util, "module_from_spec") as module, \
                patch.object(m, "execute") as execute:
            m.main()
            execute.assert_called_once_with(module.return_value, "add", "example.net")
        with patch.object(m.os, "geteuid", return_value=0), \
                patch.object(m.sys, "argv", ["vpn-domain", "add", "example.net", "--confirm-downtime"]):
            with self.assertRaisesRegex(RuntimeError, "Usage:"):
                m.main()

    def test_rollback_preserves_current_clients(self):
        self.cfg["inbounds"][0].update(tag="vless-in", streamSettings={"synthetic": "identity"})
        self.config.write_text(json.dumps(self.cfg))
        self.old = self.config.read_bytes(), self.domains.read_bytes()
        self.execute("add", "current.net")
        self.old = self.config.read_bytes(), self.domains.read_bytes()
        m.execute(self.d, "rollback", ["domain:ru", "domain:xn--p1ai", "domain:previous.net"],
                  identity={"synthetic": "identity"})
        cfg = json.loads(self.config.read_text())
        self.assertEqual(cfg["inbounds"], self.cfg["inbounds"])
        self.assertIn("previous.net", self.domains.read_text())
        self.assertNotIn("current.net", self.domains.read_text())

    def test_rollback_wrong_identity_refused(self):
        self.cfg["inbounds"][0].update(tag="vless-in", streamSettings={"synthetic": "identity"})
        self.config.write_text(json.dumps(self.cfg))
        with self.assertRaisesRegex(RuntimeError, "identity differs"):
            m.execute(self.d, "rollback", ["domain:ru", "domain:xn--p1ai"], identity={"wrong": True})
        self.assertEqual(self.events, [])

    def test_noop(self):
        self.assertEqual(self.execute("add", "RU"), "No change\n")
        self.assertEqual(self.execute("remove", "absent.net"), "No change\n")
        self.assertEqual(self.events, [])

    def test_required_and_invalid(self):
        for name in ("ru", "рф", "xn--p1ai"):
            with self.assertRaisesRegex(RuntimeError, "built-in"):
                self.execute("remove", name)
        for name in ("https://example.net", "*.example.net", "-bad.net", "", "a..b"):
            with self.assertRaisesRegex(RuntimeError, "invalid domain"):
                self.execute("add", name)
        self.assertEqual(self.events, [])

    def test_policy_mismatch(self):
        self.domains.write_text("domain:ru\n")
        with self.assertRaisesRegex(RuntimeError, "policy mismatch"):
            self.execute("add", "example.net")
        self.assertEqual(self.events, [])

    def test_validation_failure(self):
        self.d.validate_production.side_effect = RuntimeError("invalid Xray")
        with self.assertRaisesRegex(RuntimeError, "invalid Xray"):
            self.execute("add", "example.net")
        self.assertEqual(self.old, (self.config.read_bytes(), self.domains.read_bytes()))
        self.d.run.assert_not_called()
        self.assertEqual(list(self.config.parent.glob(".vpn-domain-*")), [])

    def test_second_write_failure_restores_originals(self):
        real = m.replace
        count = 0
        def fail_once(src, dst):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("injected failure")
            real(src, dst)
        with patch.object(m, "replace", side_effect=fail_once):
            with self.assertRaisesRegex(RuntimeError, "original files restored"):
                self.execute("add", "example.net")
        self.assertEqual(self.old, (self.config.read_bytes(), self.domains.read_bytes()))
        self.assertEqual(self.events, ["validate", "stop", "start"])

    def test_start_failure_not_success(self):
        self.d.wait_pair.side_effect = RuntimeError("readiness failed")
        with self.assertRaisesRegex(RuntimeError, "startup NOT confirmed"):
            self.execute("add", "example.net")
        m.policy(json.loads(self.config.read_text()), self.domains.read_text())
        self.assertIn("example.net", self.domains.read_text())

    def test_unexpected_rule_refused(self):
        self.cfg["routing"]["rules"][1]["port"] = "443"
        self.config.write_text(json.dumps(self.cfg))
        with self.assertRaisesRegex(RuntimeError, "unsupported direct domain rule"):
            self.execute("add", "example.net")
        self.assertEqual(self.events, [])


if __name__ == "__main__":
    unittest.main()
