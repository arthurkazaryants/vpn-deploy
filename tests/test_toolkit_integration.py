"""Configuration-contract integration; Xray key generation is mocked."""
import copy
import importlib.machinery
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


identity = load('identity', 'tools/vpn_identity.py')
installer = load('installer', 'tools/vpn-deploy')
recovery = load('recovery', 'tools/vpn_recovery.py')
domain = load('domain', 'tools/vpn-domain')
deploy = load('deploy', 'production/ru-vpn-deploy.py')


class ToolkitContracts(unittest.TestCase):
    def generate(self, role, relay=None):
        with patch.object(deploy, 'out', return_value='PrivateKey: ' + 'A'*43 + '\nPassword (PublicKey): ' + 'B'*43):
            return identity.generate(deploy, role, role + '.example', 443, 'owner', relay)

    def snapshot(self, role, cfg, uri, domains):
        return {'format': 1, 'role': role, 'xray': deploy.XRAY,
                'mosdns': deploy.PIN if role == 'gateway' else None,
                'config': cfg, 'template': uri, 'domains': sorted(domains)}

    def test_standalone_to_gateway_to_restore_contract(self):
        direct, relay = self.generate('standalone')
        installer.base_config(direct)
        recovery.validate(deploy, installer, self.snapshot('standalone', direct, relay, []))
        gateway, uri = self.generate('gateway', relay)
        installer.base_config(gateway)
        config, domains = deploy.gateway_config(gateway)
        payload = self.snapshot('gateway', config, uri, domains)
        restored = recovery.validate(deploy, installer, copy.deepcopy(payload))
        self.assertEqual(restored['config'], config)
        self.assertEqual(restored['template'], uri)
        self.assertEqual(deploy.domain_policy(restored['domains']), domains)
        self.assertEqual(next(o for o in config['outbounds'] if o['tag'] == 'nl-relay')['settings']['id'], urlsplit(relay).username)
        self.assertEqual(sum(o['tag'] == 'dns-to-mosdns' for o in config['outbounds']), 1)
        self.assertEqual(sum(i['tag'] == 'dns-socks' for i in config['inbounds']), 1)
        # An already-integrated config must not enter gateway_config a second time.
        with self.assertRaises(RuntimeError):
            deploy.gateway_config(copy.deepcopy(config))

    def test_incomplete_gateway_input_rejected_before_mutation(self):
        _, relay = self.generate("standalone")
        cfg, _ = self.generate("gateway", relay)
        rule = next(r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "direct")
        rule["domain"] = ["domain:ru"]
        original = copy.deepcopy(cfg)
        with self.assertRaisesRegex(RuntimeError, "required direct suffixes"):
            deploy.gateway_config(cfg)
        self.assertEqual(cfg, original)

    def test_policy_rollback_preserves_post_backup_client_state(self):
        _, relay = self.generate('standalone')
        config, uri = self.generate('gateway', relay)
        config, domains = deploy.gateway_config(config)
        old = copy.deepcopy(self.snapshot('gateway', config, uri, domains))
        text = '\n'.join(sorted(domains)) + '\n'
        updated, updated_policy = domain.edit(config, text, 'add', 'example.net')
        current = json.loads(updated)
        clients = current['inbounds'][0]['settings']['clients']
        clients[:] = [{'email': 'new-device', 'id': 'synthetic-new'}]
        expected = copy.deepcopy(current)
        rolled, policy = domain.edit(current, updated_policy.decode(), 'rollback', old['domains'])
        result = json.loads(rolled)
        self.assertEqual(result['inbounds'], expected['inbounds'])
        self.assertEqual(result['outbounds'], expected['outbounds'])
        self.assertEqual(deploy.domain_policy(policy.decode().splitlines()), domains)
        self.assertNotEqual(result['inbounds'][0]['settings']['clients'], old['config']['inbounds'][0]['settings']['clients'])


if __name__ == '__main__':
    unittest.main()
