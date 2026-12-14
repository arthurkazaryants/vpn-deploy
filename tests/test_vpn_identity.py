import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

spec = importlib.util.spec_from_file_location('identity', Path(__file__).resolve().parents[1] / 'tools/vpn_identity.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Identity(unittest.TestCase):
    def setUp(self):
        self.d = SimpleNamespace(XRAY='pinned', out=Mock(return_value='PrivateKey: ' + 'A'*43 + '\nPassword (PublicKey): ' + 'B'*43 + '\nHash32: ignored'))
        self.uri = 'vless://00000000-0000-4000-8000-000000000001@relay.example:8443?security=reality&type=xhttp&pbk=' + 'C'*43 + '&sid=0123456789abcdef&sni=target.example'

    def test_standalone(self):
        cfg, uri = m.generate(self.d, 'standalone', 'vpn.example', 443, 'owner')
        v = cfg['inbounds'][0]
        self.assertEqual(cfg['outbounds'][0]['tag'], 'direct')
        self.assertEqual(cfg['api']['listen'], '127.0.0.1:10085')
        self.assertEqual(urlsplit(uri).username, v['settings']['clients'][0]['id'])
        self.assertEqual(parse_qs(urlsplit(uri).query)['pbk'], ['B'*43])
        self.assertNotIn('A'*43, uri)
        self.assertEqual(v['streamSettings']['realitySettings']['shortIds'], parse_qs(urlsplit(uri).query)['sid'])
        self.assertIn('--network', self.d.out.call_args.args)

    def test_gateway(self):
        cfg, _ = m.generate(self.d, 'gateway', '192.0.2.1', 443, 'owner', self.uri)
        self.assertEqual([o['tag'] for o in cfg['outbounds']], ['blocked', 'direct', 'nl-relay'])
        self.assertEqual(cfg['routing']['rules'][-1]['outboundTag'], 'nl-relay')
        self.assertEqual(cfg['outbounds'][-1]['settings']['port'], 8443)
        self.assertEqual(cfg['outbounds'][-1]['streamSettings']['realitySettings']['password'], 'C'*43)

    def test_wrong_role_or_missing_relay(self):
        for role, uri in [('gateway', None), ('standalone', self.uri)]:
            with self.assertRaisesRegex(RuntimeError, 'requires relay'):
                m.generate(self.d, role, 'vpn.example', 443, 'owner', uri)
        self.d.out.assert_not_called()

    def test_reject_unhandled_relay_parameters(self):
        for uri in [self.uri + '&pbk=duplicate', self.uri + '&flow=xtls-rprx-vision', self.uri + '&mode=packet-up', 'https://relay.example']:
            with self.assertRaises(RuntimeError):
                m.relay_outbound(uri)

    def test_key_parser_rejects_missing_and_duplicates(self):
        for text in ['PrivateKey: ' + 'A'*43, self.d.out.return_value + '\nPublicKey: ' + 'C'*43]:
            with self.assertRaises(RuntimeError):
                m.keypair(text)

    def test_reject_invalid_endpoint_and_client(self):
        for host, name in [('https://example.com', 'owner'), ('vpn.example', 'Bad Name')]:
            with self.assertRaises(RuntimeError):
                m.generate(self.d, 'standalone', host, 443, name)
        self.d.out.assert_not_called()

if __name__ == '__main__':
    unittest.main()
