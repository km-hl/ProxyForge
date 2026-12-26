"""Controller API tests for Phase 12 tiered AgentBodyLimit and heartbeat certificate reporting."""
import os
from pathlib import Path
import tempfile
import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from proxyforge.control.agent_api import attach_agent_routes
from proxyforge.control.control_store import ControlStore


def _base_metadata(**overrides):
    data = {
        'instance_id': 'a' * 32,
        'hostname': 'edge-1',
        'machine_id': 'b' * 64,
        'os': 'debian',
        'os_version': '12',
        'arch': 'amd64',
        'agent_version': '0.6.0',
        'protocol_version': 1,
        'job_protocol_version': 1,
        'runtime_protocol_version': 1,
        'deployment_protocol_version': 1,
        'landing_protocol_version': 1,
        'chain_protocol_version': 1,
        'gost_protocol_version': 1,
        'self_upgrade_protocol_version': 1,
        'bundle_sha256': 'c' * 64,
        'nftables_capable': True,
        'uptime': 100,
        'addresses': ['1.2.3.4'],
        'supported': True,
        'singbox': {'installed': True, 'running': True, 'version': 'sing-box version 1.14.2', 'status': 'running'},
    }
    data.update(overrides)
    return data


class Phase12ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / 'control.db'
        self.store = ControlStore(self.db_path)
        self.app = FastAPI()
        attach_agent_routes(self.app, lambda: True, lambda: self.store)
        self.client = TestClient(self.app)

        reg = self.store.issue_registration('Edge-1')
        res = self.client.post(
            '/api/agent/register',
            json={**_base_metadata(), 'registration_token': reg['registration_token']},
        )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.agent_id = body['agent_id']
        self.agent_headers = {'Authorization': f"Bearer {body['agent_token']}"}

    def test_heartbeat_accepts_optional_certificates_and_preserves_legacy_compat(self):
        # Legacy Agent without certificates field continues to work seamlessly.
        r_legacy = self.client.post('/api/agent/heartbeat', json=_base_metadata(), headers=self.agent_headers)
        self.assertEqual(r_legacy.status_code, 200, r_legacy.text)

        # Upgraded Agent sends structured ACME certificate summaries.
        certs = [{
            'cert_name': 'landing',
            'domain': 'vpn.example.com',
            'tls_mode': 'acme_dns',
            'status': 'expiring',
            'expires': '2027-01-10T00:00:00+00:00',
            'days': 14,
            'last_renewal_status': 'issued_or_renewed',
        }]
        r_certs = self.client.post(
            '/api/agent/heartbeat',
            json=_base_metadata(certificates=certs),
            headers=self.agent_headers,
        )
        self.assertEqual(r_certs.status_code, 200, r_certs.text)

        detail = self.client.get(f'/api/agents/{self.agent_id}').json()
        self.assertEqual(len(detail['metadata']['certificates']), 1)
        self.assertEqual(detail['metadata']['certificates'][0]['domain'], 'vpn.example.com')
        self.assertEqual(detail['metadata']['certificates'][0]['days'], 14)

    def test_tiered_agent_body_limit_allows_64k_on_batch_endpoints_and_keeps_16k_default(self):
        # Heartbeat >16 KiB is still rejected with 413.
        big_hb = _base_metadata(addresses=['1.2.3.4'] + ['a' * 120] * 200)
        r_hb = self.client.post('/api/agent/heartbeat', json=big_hb, headers=self.agent_headers)
        self.assertEqual(r_hb.status_code, 413)

        # /api/agent/adoptions/secrets accepts ~28 KiB (>16 KiB, <64 KiB).
        items = [
            {
                'source_key': f'adopt-{i:016x}',
                'credentials': {'password': 'p' * 2000},
                'inbound': {'type': 'anytls', 'listen_port': 20000 + i},
            }
            for i in range(12)
        ]
        r_sec = self.client.post(
            '/api/agent/adoptions/secrets',
            json={'instance_id': 'a' * 32, 'items': items},
            headers=self.agent_headers,
        )
        self.assertEqual(r_sec.status_code, 200, r_sec.text)
        self.assertEqual(r_sec.json()['saved_count'], 12)

        # /api/agent/adoptions/secrets >64 KiB is rejected with 413.
        huge_items = [{'source_key': f'adopt-{i:016x}', 'credentials': {'blob': 'x' * 5000}} for i in range(15)]
        r_huge = self.client.post(
            '/api/agent/adoptions/secrets',
            json={'instance_id': 'a' * 32, 'items': huge_items},
            headers=self.agent_headers,
        )
        self.assertEqual(r_huge.status_code, 413)


if __name__ == '__main__':
    unittest.main()
