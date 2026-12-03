"""Tests for Phase 11.2 uTLS connection fingerprint consistency and cert-pin separation."""
import base64
import json
from pathlib import Path
import unittest
import urllib.parse

import yaml

from proxyforge.subscription import links, minimal_profile, singbox


class UtlsFingerprintTests(unittest.TestCase):
    def test_singbox_never_confuses_cert_sha256_fingerprint_with_utls(self):
        sha256_pin = 'a' * 64
        colon_pin = ':'.join(['ab'] * 32)
        nodes = [
            {
                'name': 'Trojan-CertPin',
                'type': 'trojan',
                'server': 'tr.example.com',
                'port': 443,
                'password': 'pw1',
                'sni': 'tr.example.com',
                'fingerprint': sha256_pin,
            },
            {
                'name': 'Trojan-Both',
                'type': 'trojan',
                'server': 'tr2.example.com',
                'port': 443,
                'password': 'pw2',
                'sni': 'tr2.example.com',
                'fingerprint': colon_pin,
                'client-fingerprint': 'firefox',
            },
            {
                'name': 'AnyTLS-Utls',
                'type': 'anytls',
                'server': 'any.example.com',
                'port': 443,
                'password': 'pw3',
                'sni': 'any.example.com',
                'client-fingerprint': 'safari',
            },
        ]
        outbounds = {
            n['name']: singbox.convert_proxy_to_singbox(n)
            for n in nodes
        }

        # Cert SHA256 pin MUST NOT leak into tls.utls.fingerprint
        self.assertNotIn('utls', outbounds['Trojan-CertPin']['tls'])
        # Explicit client-fingerprint wins over cert pin
        self.assertEqual(outbounds['Trojan-Both']['tls']['utls'], {'enabled': True, 'fingerprint': 'firefox'})
        self.assertEqual(outbounds['AnyTLS-Utls']['tls']['utls'], {'enabled': True, 'fingerprint': 'safari'})

    def test_uri_export_emits_fp_for_vless_trojan_anytls_and_skips_cert_pin(self):
        sha256_pin = 'f' * 64
        nodes = [
            {
                'name': 'Vless-Pin',
                'type': 'vless',
                'server': 'v.example.com',
                'port': 443,
                'uuid': '11111111-1111-4111-8111-111111111111',
                'tls': True,
                'servername': 'www.amazon.com',
                'fingerprint': sha256_pin,
                'client-fingerprint': 'chrome',
                'reality-opts': {'public-key': 'B' * 43, 'short-id': '1234abcd'},
            },
            {
                'name': 'Trojan-Utls',
                'type': 'trojan',
                'server': 't.example.com',
                'port': 443,
                'password': 'secret',
                'sni': 't.example.com',
                'fingerprint': sha256_pin,
                'client-fingerprint': 'edge',
            },
            {
                'name': 'Trojan-CertOnly',
                'type': 'trojan',
                'server': 't2.example.com',
                'port': 443,
                'password': 'secret',
                'sni': 't2.example.com',
                'fingerprint': sha256_pin,
            },
            {
                'name': 'AnyTLS-Utls',
                'type': 'anytls',
                'server': 'a.example.com',
                'port': 443,
                'password': 'secret',
                'sni': 'a.example.com',
                'client-fingerprint': 'safari',
            },
        ]
        raw_lines = [links.render_proxy_uri(n) for n in nodes]
        by_name = {urllib.parse.unquote(urllib.parse.urlsplit(u).fragment): urllib.parse.parse_qs(urllib.parse.urlsplit(u).query) for u in raw_lines}

        self.assertEqual(by_name['Vless-Pin'].get('fp'), ['chrome'])
        self.assertEqual(by_name['Trojan-Utls'].get('fp'), ['edge'])
        self.assertNotIn('fp', by_name['Trojan-CertOnly'])
        self.assertEqual(by_name['AnyTLS-Utls'].get('fp'), ['safari'])

    def test_minimal_profile_and_example_template_set_global_client_fingerprint(self):
        cfg = minimal_profile.build_minimal_mihomo_config([
            {'name': 'N1', 'type': 'ss', 'server': '203.0.113.1', 'port': 8388, 'cipher': 'aes-256-gcm', 'password': 'pw'},
        ])
        self.assertEqual(cfg.get('global-client-fingerprint'), 'chrome')

        example = yaml.safe_load((Path(__file__).resolve().parents[1] / 'template.example.yaml').read_text(encoding='utf-8'))
        self.assertEqual(example.get('global-client-fingerprint'), 'chrome')


if __name__ == '__main__':
    unittest.main()
