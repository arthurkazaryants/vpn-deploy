"""Offline tests of client operations; no live Xray or credentials."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "tools/vpn-user"
if not path.exists():
    path = Path(__file__).with_name("vpn-user")
loader = importlib.machinery.SourceFileLoader("vpn_user", str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)


class ClientOperations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "xray-test"
        self.config = self.base / "config/vless.json"
        self.config.parent.mkdir(parents=True)
        self.config.write_text(json.dumps({"inbounds": [{"tag": "vless-in",
            "settings": {"clients": [{"email": "old", "id": "test-id"}]}}]}))
        self.live = {"old"}
        self.inspect = {"Id": "container-id", "State": {"Running": True},
                        "Mounts": [{"Destination": module.MOUNT, "Type": "bind",
                                    "RW": False, "Source": str(self.config.parent)}],
                        "Config": {"Cmd": ["run", "-config", module.MOUNT + "/vless.json"]}}
        self.fake = patch.object(module, "docker", return_value=json.dumps([self.inspect]))
        self.fake.start()
        self.addCleanup(self.fake.stop)
        self.users = module.Users(self.base, self.config, "xray-test", "standalone")
        p = patch.object(module.os, "fchown")
        p.start()
        self.addCleanup(p.stop)
        self.users.runtime_users = lambda: self.live.copy()
        self.users.profile = lambda user, inbound: "TEST-URI"
        self.users.run = lambda *args: ""
        self.users.api = self.api

    def api(self, command, *args):
        if command == "adu":
            delta = json.loads((self.config.parent / Path(args[0]).name).read_text())
            self.live.add(delta["inbounds"][0]["settings"]["clients"][0]["email"])
        elif command == "rmu":
            self.live.remove(args[-1])

    def names(self):
        return {u["email"] for u in json.loads(self.config.read_text())
                ["inbounds"][0]["settings"]["clients"]}

    def execute(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.users.execute(*args)
        return output.getvalue()

    def test_legacy_standalone(self):
        self.assertEqual(module.layout(self.root),
                         (self.base, self.config, "xray-test", "standalone"))

    def test_gateway_unmigrated_refused(self):
        base = self.root / "xray/.mosdns-deploy"
        base.mkdir(parents=True)
        (base / "production.json").touch()
        with self.assertRaisesRegex(SystemExit, "not migrated"):
            module.layout(self.root)

    def test_gateway_directory(self):
        base = self.root / "xray/.mosdns-deploy"
        config = base / "xray-config/vless.json"
        config.parent.mkdir(parents=True)
        config.touch()
        (base / "production.json").touch()
        self.assertEqual(module.layout(self.root),
                         (base.parent, config, "xray", "gateway"))

    def test_overlapping_file_mount_rejected(self):
        self.inspect["Mounts"].append({"Destination": module.MOUNT + "/vless.json"})
        with patch.object(module, "docker", return_value=json.dumps([self.inspect])):
            with self.assertRaisesRegex(SystemExit, "Unexpected live"):
                module.Users(self.base, self.config, "xray-test", "standalone")

    def test_list_show(self):
        self.assertIn("old", self.execute("list"))
        self.assertEqual(self.execute("show", "old"), "TEST-URI\n")

    def test_add_revoke(self):
        self.assertEqual(self.execute("add", "new"), "TEST-URI\n")
        self.assertEqual(self.names(), {"old", "new"})
        self.assertEqual(self.live, self.names())
        self.execute("revoke", "old")
        self.assertEqual(self.names(), {"new"})
        self.assertEqual(self.live, self.names())
        self.assertEqual(list(self.config.parent.glob(".vpn-user-*")), [])

    def test_validation_failure_preserves_old(self):
        with patch.object(self.users, "run", side_effect=RuntimeError("bad config")):
            with self.assertRaises(RuntimeError):
                self.execute("add", "new")
        self.assertEqual(self.names(), {"old"})
        self.assertEqual(self.live, self.names())
        self.assertEqual(list(self.config.parent.glob(".vpn-user-*")), [])

    def test_api_failure_keeps_revocation_and_reports_mismatch(self):
        with patch.object(self.users, "api", side_effect=RuntimeError("API failed")):
            with self.assertRaisesRegex(SystemExit, "runtime update NOT confirmed"):
                self.execute("revoke", "old")
        self.assertEqual(self.names(), set())
        self.assertEqual(self.live, {"old"})
        with self.assertRaisesRegex(SystemExit, "Runtime/config mismatch"):
            self.execute("list")
        self.live = self.names()  # simulate restart loading persistent state
        self.assertIn("Total: 0", self.execute("list"))

    def test_api_failure_add_does_not_print_profile(self):
        out = io.StringIO()
        with patch.object(self.users, "api", side_effect=RuntimeError("API failed")):
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                self.users.execute("add", "new")
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(self.names(), {"old", "new"})
        self.assertEqual(self.live, {"old"})


if __name__ == "__main__":
    unittest.main()
