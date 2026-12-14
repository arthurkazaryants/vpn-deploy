import importlib.util
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    "mosdns_failover", Path(__file__).resolve().parents[1] / "poc/mosdns/failover-test.py"
)
failover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(failover)


def relay_config(address, port):
    return {"outbounds": [
        {"tag": "blocked", "protocol": "blackhole"},
        {"tag": "nl-relay", "protocol": "vless",
         "settings": {"address": address, "port": port}},
    ]}


class FailoverTargetTests(unittest.TestCase):
    def test_reads_relay_address_and_port_from_the_test_config(self):
        targets = failover.failover_targets(relay_config("192.0.2.11", 9443))
        self.assertEqual(targets["nl"], ("192.0.2.11", "9443"))
        another = failover.failover_targets(relay_config("198.51.100.24", 443))
        self.assertEqual(another["nl"], ("198.51.100.24", "443"))
        self.assertEqual(targets["yandex1"], another["yandex1"])
        self.assertEqual(targets["yandex2"], another["yandex2"])

    def test_accepts_a_single_legacy_vnext_endpoint(self):
        config = relay_config("203.0.113.5", 8443)
        outbound = config["outbounds"][1]
        outbound["settings"] = {"vnext": [outbound["settings"]]}
        self.assertEqual(failover.failover_targets(config)["nl"], ("203.0.113.5", "8443"))
        outbound["settings"]["vnext"] *= 2
        with self.assertRaisesRegex(ValueError, "one nl-relay"):
            failover.failover_targets(config)

    def test_rejects_endpoints_the_ipv4_rules_cannot_target(self):
        for address, port in (("relay.example.net", 443), ("2001:db8::1", 443),
                              ("0.0.0.0", 443), ("192.0.2.11", 0),
                              ("192.0.2.11", "443")):
            with self.subTest(address=address, port=port), self.assertRaisesRegex(ValueError, "IPv4 literal"):
                failover.failover_targets(relay_config(address, port))

    def test_rejects_ambiguous_or_missing_relay(self):
        config = relay_config("192.0.2.11", 443)
        config["outbounds"].append(relay_config("192.0.2.12", 443)["outbounds"][1])
        for invalid in (config, {"outbounds": []}):
            with self.assertRaisesRegex(ValueError, "one nl-relay"):
                failover.failover_targets(invalid)
