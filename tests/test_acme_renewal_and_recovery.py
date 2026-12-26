"""Pure-stdlib unit tests for Phase 12 Agent reliability features.

Covers:
1. ACME auto-renewal cooldown, active-cert filtering, summary snapshot, and targeted sing-box/Caddy reload.
2. SingboxInstanceManager certificate content SHA256 change detection.
3. Non-blocking Agent 12h renewal scheduler and heartbeat certificate summary reader.
4. nftables `table inet proxyforge_users` persistence & reboot self-healing.
5. Tiered Agent HTTP payload limits (512 KiB response, 64 KiB batch POST) and batched adoption credential uploads.
"""
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest

from agent.acme_manager import AcmeError, AcmeManager, FAILURE_COOLDOWN_SECONDS
from agent.caddy_manager import CaddyManager
from agent.client import (
    AgentConnectionError,
    BATCH_REQUEST_LIMIT,
    Client,
    DEFAULT_REQUEST_LIMIT,
    MAX_RESPONSE_BYTES,
)
from agent.main import _chunk_adopted_credential_items, _maybe_schedule_cert_renewal
from agent.nft_users import NftUserCounters
from agent.runtime_engine import (
    CADDY_PROFILE,
    RUNTIME_PROFILES,
    RuntimeCoordinator,
    RuntimeEngine,
    SINGBOX_PROFILE,
    SingboxInstanceManager,
)
from agent.runtime_spec import CADDY_RELEASE, RELEASE, SERVICE_CADDY, SERVICE_SINGBOX, revision
from agent.system_info import read_certificates_summary


class _MemoryBackend:
    def __init__(self, profile):
        self.profile = profile
        self.uid = None
        self.gid = None
        self.is_active = True
        self.current_release = None
        self.reload_count = 0
        self.activate_count = 0

    def active(self):
        return self.is_active

    def matches(self, release_dir):
        return self.is_active and self.current_release == Path(release_dir)

    def check(self, release_dir):
        return None

    def activate(self, release_dir):
        self.current_release = Path(release_dir)
        self.is_active = True
        self.activate_count += 1

    def reload(self, release_dir):
        self.current_release = Path(release_dir)
        self.is_active = True
        self.reload_count += 1

    def stop(self):
        self.is_active = False


class _MemoryRuntimeEngine(RuntimeEngine):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pointers = {}

    def pointer(self, name):
        return self._pointers.get(name)

    def set_pointer(self, name, target):
        if target is None:
            self._pointers.pop(name, None)
        else:
            self._pointers[name] = target


class _FakeDownloader:
    def __init__(self, name):
        self.name = name

    def __call__(self, directory, arch, guard=lambda: None):
        binary = Path(directory) / self.name
        binary.write_bytes(b'#!/bin/sh\nexit 0\n')
        if os.name == 'posix':
            binary.chmod(0o755)


class AcmeRenewalAndTargetedReloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'runtime'
        self.root.mkdir()
        self.acme_dir = self.root / 'acme'

    def test_cooldown_and_active_cert_filtering(self):
        certbot_calls = []

        def issue_runner(args, **kwargs):
            if args[0] == 'certbot' and args[1] == 'certonly':
                name = args[args.index('--cert-name') + 1]
                certbot_calls.append(name)
                lineage = self.acme_dir / 'acme' / name / 'config' / 'live' / name
                lineage.mkdir(parents=True, exist_ok=True)
                (lineage / 'fullchain.pem').write_text(f'CERT-{name}-V1', encoding='utf-8')
                (lineage / 'privkey.pem').write_text(f'KEY-{name}-V1', encoding='utf-8')
                return 'ok'
            if '-enddate' in args:
                return 'issuer=CN=R3\nnotAfter=Dec 31 00:00:00 2027 GMT\n'
            if '-pubkey' in args or '-pubout' in args:
                return 'PUB'
            return 'Verified OK'

        resolver = lambda host, port, type=None: [(2, 1, 6, '', ('8.8.8.8', 0))]
        mgr = AcmeManager(
            self.acme_dir,
            runner=issue_runner,
            ip_reader=lambda: {'ipv4': '8.8.8.8', 'ipv6': ''},
            resolver=resolver,
            port_checker=lambda *a, **kw: None,
            which=lambda name: '/usr/bin/' + name,
        )
        mgr.ensure_certificate('landing', 'a.example.com', tls_mode='acme_http')
        mgr.ensure_certificate('orphan-node', 'orphan.example.com', tls_mode='acme_http')

        # Active filter excludes orphan-node from summary & checks.
        summary_file = self.root / 'certificates.json'
        items = mgr.write_certificates_summary(summary_file, active_cert_names={'landing'})
        self.assertEqual([i['cert_name'] for i in items], ['landing'])
        parsed = read_certificates_summary(summary_file)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]['domain'], 'a.example.com')

        # Failing renewal records cooldown; second attempt within 6h skips certbot!
        fail_attempts = []

        def failing_runner(args, **kwargs):
            if args[0] == 'certbot':
                fail_attempts.append(args[args.index('--cert-name') + 1])
                raise AcmeError('temporary ACME error')
            if '-checkend' in args and '2592000' in args:
                raise AcmeError('expiring')
            return 'PUB'

        fail_mgr = AcmeManager(
            self.acme_dir,
            runner=failing_runner,
            ip_reader=lambda: {'ipv4': '8.8.8.8', 'ipv6': ''},
            resolver=resolver,
            port_checker=lambda *a, **kw: None,
            which=lambda name: '/usr/bin/' + name,
        )
        t0 = 1_700_000_000.0
        r1 = fail_mgr.renew_due_certificates(active_cert_names={'landing'}, now=t0)
        self.assertEqual(len(r1), 1)
        self.assertEqual(r1[0]['status'], 'failed')
        self.assertEqual(fail_attempts, ['landing'])

        # Within 6h cooldown: check_due reports due_count=0 and renew returns status='cooldown'.
        chk = fail_mgr.check_due_certificates(active_cert_names={'landing'}, now=t0 + 3600)
        self.assertEqual(chk['due_count'], 0)
        self.assertEqual(chk['cooldown'], ['landing'])
        r2 = fail_mgr.renew_due_certificates(active_cert_names={'landing'}, now=t0 + 3600)
        self.assertEqual(r2[0]['status'], 'cooldown')
        self.assertEqual(fail_attempts, ['landing'])

        # After 6h cooldown expires, check_due reports due_count=1 again.
        chk_after = fail_mgr.check_due_certificates(
            active_cert_names={'landing'},
            now=t0 + FAILURE_COOLDOWN_SECONDS + 10,
        )
        self.assertEqual(chk_after['due_count'], 1)
        self.assertEqual(chk_after['due'], ['landing'])

    def test_singbox_instance_sync_detects_cert_content_change_and_targeted_restart(self):
        systemctl_calls = []
        active_units = set()

        def fake_systemctl(args):
            systemctl_calls.append(tuple(args))
            if args[:2] == ['is-active', '--quiet']:
                return SimpleNamespace(returncode=0 if args[2] in active_units else 3, stdout='', stderr='')
            if args[:1] == ['list-units']:
                lines = [f'{u} loaded active running desc' for u in sorted(active_units)]
                return SimpleNamespace(returncode=0, stdout='\n'.join(lines) + ('\n' if lines else ''), stderr='')
            if args[:1] in (['restart'], ['start']):
                active_units.add(args[1])
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            if args[:2] == ['disable', '--now']:
                active_units.discard(args[2])
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        sb_backend = _MemoryBackend(SINGBOX_PROFILE)
        sb_engine = _MemoryRuntimeEngine(self.root, sb_backend, 'amd64', downloader=_FakeDownloader('sing-box'), profile=SINGBOX_PROFILE)
        inst_mgr = SingboxInstanceManager(
            self.root,
            backend=sb_backend,
            systemctl_runner=fake_systemctl,
            probe_tcp=False,
        )

        cert_dir = self.root / 'certs' / 'landing'
        cert_dir.mkdir(parents=True)
        cert_file = cert_dir / 'fullchain.pem'
        key_file = cert_dir / 'privkey.pem'
        cert_file.write_text('CERT-V1', encoding='utf-8')
        key_file.write_text('KEY-V1', encoding='utf-8')

        desired = {
            'anytls-8443': {
                'inbounds': [{
                    'type': 'anytls',
                    'tag': 'managed-landing',
                    'listen': '::',
                    'listen_port': 8443,
                    'users': [{'password': 'pw'}],
                    'tls': {
                        'enabled': True,
                        'server_name': 'vpn.example.com',
                        'certificate_path': str(cert_file),
                        'key_path': str(key_file),
                    },
                }],
                'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            },
            'shadowsocks-12201': {
                'inbounds': [{
                    'type': 'shadowsocks',
                    'tag': 'managed-node-ss',
                    'listen': '::',
                    'listen_port': 12201,
                    'method': '2022-blake3-aes-256-gcm',
                    'password': 'A' * 44,
                }],
                'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            },
        }
        job1 = {
            'id': 'a' * 32,
            'type': 'landing.apply',
            'payload': {'deployment_id': '1' * 32, 'revision': 1, 'spec_hash': '0' * 64},
            'deployment_revision': revision('a' * 32, 'landing.apply', {'deployment_id': '1' * 32, 'revision': 1, 'spec_hash': '0' * 64}),
        }
        inst_mgr.sync(desired, sb_engine, job1)
        systemctl_calls.clear()

        # Sync with unchanged config & unchanged cert -> ZERO restarts!
        job2 = {
            'id': 'b' * 32,
            'type': 'landing.apply',
            'payload': {'deployment_id': '1' * 32, 'revision': 2, 'spec_hash': '0' * 64},
            'deployment_revision': revision('b' * 32, 'landing.apply', {'deployment_id': '1' * 32, 'revision': 2, 'spec_hash': '0' * 64}),
        }
        inst_mgr.sync(desired, sb_engine, job2)
        restarts = [c for c in systemctl_calls if c[:1] == ('restart',)]
        self.assertEqual(restarts, [])

        # Overwrite certificate file content at the SAME path -> sync restarts ONLY anytls-8443!
        cert_file.write_text('CERT-V2', encoding='utf-8')
        job3 = {
            'id': 'c' * 32,
            'type': 'landing.apply',
            'payload': {'deployment_id': '1' * 32, 'revision': 3, 'spec_hash': '0' * 64},
            'deployment_revision': revision('c' * 32, 'landing.apply', {'deployment_id': '1' * 32, 'revision': 3, 'spec_hash': '0' * 64}),
        }
        inst_mgr.sync(desired, sb_engine, job3)
        restarts = [c[1] for c in systemctl_calls if c[:1] == ('restart',)]
        self.assertEqual(restarts, ['proxyforge-singbox@anytls-8443.service'])

        # Direct targeted restart helper restarts ONLY instances referencing the updated path!
        systemctl_calls.clear()
        restarted = inst_mgr.restart_instances_referencing_paths([str(cert_file)])
        self.assertEqual(restarted, ['anytls-8443'])
        restarts = [c[1] for c in systemctl_calls if c[:1] == ('restart',)]
        self.assertEqual(restarts, ['proxyforge-singbox@anytls-8443.service'])

    def test_coordinator_renew_due_reloads_caddy_and_only_affected_singbox_instance(self):
        systemctl_calls = []
        active_units = {'proxyforge-singbox@anytls-8443.service', 'proxyforge-singbox@shadowsocks-12201.service'}

        def fake_systemctl(args):
            systemctl_calls.append(tuple(args))
            if args[:2] == ['is-active', '--quiet']:
                return SimpleNamespace(returncode=0 if args[2] in active_units else 3, stdout='', stderr='')
            if args[:1] == ['list-units']:
                lines = [f'{u} loaded active running desc' for u in sorted(active_units)]
                return SimpleNamespace(returncode=0, stdout='\n'.join(lines) + '\n', stderr='')
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        sb_backend = _MemoryBackend(SINGBOX_PROFILE)
        caddy_root = self.root / 'services' / 'caddy'
        caddy_root.mkdir(parents=True)
        caddy_backend = _MemoryBackend(CADDY_PROFILE)
        sb_engine = _MemoryRuntimeEngine(self.root, sb_backend, 'amd64', downloader=_FakeDownloader('sing-box'), profile=SINGBOX_PROFILE)
        caddy_engine = _MemoryRuntimeEngine(caddy_root, caddy_backend, 'amd64', downloader=_FakeDownloader('caddy'), profile=CADDY_PROFILE)

        # Stage an active Caddy release so reload path runs.
        rel = caddy_root / 'releases' / ('d' * 32)
        rel.mkdir(parents=True)
        (rel / 'Caddyfile').write_text('{\n\tauto_https off\n}\n', encoding='utf-8')
        (rel / 'release.json').write_text(json.dumps({'version': CADDY_RELEASE['version']}), encoding='utf-8')
        caddy_engine.set_pointer('current', 'releases/' + ('d' * 32))
        caddy_backend.current_release = rel

        version_counter = {'v': 1}

        def runner(args, **kwargs):
            if args[0] == 'certbot' and args[1] == 'certonly':
                name = args[args.index('--cert-name') + 1]
                lineage = self.acme_dir / 'acme' / name / 'config' / 'live' / name
                lineage.mkdir(parents=True, exist_ok=True)
                ver = version_counter['v']
                (lineage / 'fullchain.pem').write_text(f'CERT-{name}-V{ver}', encoding='utf-8')
                (lineage / 'privkey.pem').write_text(f'KEY-{name}-V{ver}', encoding='utf-8')
                return 'ok'
            if '-checkend' in args and '2592000' in args and version_counter['v'] >= 2:
                raise AcmeError('due')
            if '-enddate' in args:
                return 'issuer=CN=R3\nnotAfter=Dec 31 00:00:00 2027 GMT\n'
            if '-pubkey' in args or '-pubout' in args:
                return 'PUB'
            return 'Verified OK'

        resolver = lambda host, port, type=None: [(2, 1, 6, '', ('8.8.8.8', 0))]
        acme = AcmeManager(
            self.acme_dir,
            runner=runner,
            ip_reader=lambda: {'ipv4': '8.8.8.8', 'ipv6': ''},
            resolver=resolver,
            port_checker=lambda *a, **kw: None,
            which=lambda name: '/usr/bin/' + name,
        )
        caddy_mgr = CaddyManager(caddy_root / 'state', acme_manager=acme, runtime_engine=caddy_engine)
        inst_mgr = SingboxInstanceManager(self.root, backend=sb_backend, systemctl_runner=fake_systemctl, probe_tcp=False)
        coord = RuntimeCoordinator(
            {SERVICE_SINGBOX: sb_engine, SERVICE_CADDY: caddy_engine},
            acme_manager=acme,
            caddy_manager=caddy_mgr,
            singbox_instances=inst_mgr,
        )

        # Issue 3 certs: active sing-box 'landing', active caddy 'caddy-landing', and orphan 'node-deleted'.
        sb_cert, sb_key = acme.ensure_certificate('landing', 'sb.example.com', tls_mode='acme_http')
        dest_cert, dest_key = coord._stage_singbox_certs(sb_cert, sb_key, site_id='landing')
        acme.ensure_certificate('caddy-landing', 'camo.example.com', tls_mode='acme_http')
        acme.ensure_certificate('node-deleted', 'old.example.com', tls_mode='acme_http')
        caddy_mgr.save_sites({
            'landing': {
                'site_id': 'landing',
                'domain': 'camo.example.com',
                'listen_port': 18443,
                'bind_host': '127.0.0.1',
                'tls_mode': 'acme_http',
                'backend_port': None,
                'ws_path': '',
                'camouflage_mode': 'template',
                'camouflage_template': 'corporate',
                'camouflage_url': '',
                'camouflage_dir': '',
                'email': '',
            }
        })

        # Write two sing-box instances: anytls-8443 uses dest_cert, shadowsocks-12201 has no cert.
        inst_mgr._write_instance_config('anytls-8443', json.dumps({
            'inbounds': [{'type': 'anytls', 'listen_port': 8443, 'tls': {'enabled': True, 'certificate_path': dest_cert, 'key_path': dest_key}}],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        }))
        inst_mgr._write_instance_config('shadowsocks-12201', json.dumps({
            'inbounds': [{'type': 'shadowsocks', 'listen_port': 12201}],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        }))

        # Now simulate V2 due renewal!
        version_counter['v'] = 2
        systemctl_calls.clear()
        out = coord.renew_due_certificates()
        self.assertEqual(sorted(out['renewed']), ['caddy-landing', 'landing'])
        self.assertNotIn('node-deleted', out['renewed'])
        self.assertTrue(out['reloaded_caddy'])
        self.assertEqual(caddy_backend.reload_count, 1)
        self.assertEqual(out['restarted_singbox'], ['anytls-8443'])
        self.assertEqual(Path(dest_cert).read_text(encoding='utf-8'), 'CERT-landing-V2')
        self.assertEqual((caddy_mgr.certs_dir / 'landing.crt').read_text(encoding='utf-8'), 'CERT-caddy-landing-V2')
        restarts = [c[1] for c in systemctl_calls if c[:1] == ('restart',)]
        self.assertEqual(restarts, ['proxyforge-singbox@anytls-8443.service'])


class AgentSchedulerAndNftSelfHealTests(unittest.TestCase):
    def test_non_blocking_12h_cert_renewal_scheduler(self):
        checks = []
        renew_done = threading.Event()
        state = {'last_checked': 0.0, 'worker': None}
        now_box = [100.0]

        def check_due():
            checks.append(now_box[0])
            return {'due_count': 0}

        # First run checks immediately, spawns nothing when due_count=0.
        started = _maybe_schedule_cert_renewal(
            state=state,
            now_fn=lambda: now_box[0],
            available_fn=lambda: True,
            check_fn=check_due,
            renew_fn=lambda: renew_done.set(),
            interval=43200,
        )
        self.assertFalse(started)
        self.assertEqual(len(checks), 1)

        # Within 12h interval: skipped completely.
        now_box[0] += 3600
        started2 = _maybe_schedule_cert_renewal(
            state=state,
            now_fn=lambda: now_box[0],
            available_fn=lambda: True,
            check_fn=check_due,
            renew_fn=lambda: renew_done.set(),
            interval=43200,
        )
        self.assertFalse(started2)
        self.assertEqual(len(checks), 1)

        # After 12h with due_count=1: spawns async daemon worker without blocking caller!
        now_box[0] += 43200
        started3 = _maybe_schedule_cert_renewal(
            state=state,
            now_fn=lambda: now_box[0],
            available_fn=lambda: True,
            check_fn=lambda: {'due_count': 1},
            renew_fn=lambda: renew_done.set(),
            interval=43200,
        )
        self.assertTrue(started3)
        self.assertTrue(renew_done.wait(timeout=3.0))

    def test_nft_user_counters_persist_mark_ids_and_self_heal_after_reboot(self):
        with tempfile.TemporaryDirectory() as td:
            table_present = [False]
            scripts = []

            def fake_runner(args, stdin_text=None):
                if args == ['list', 'tables']:
                    out = 'table inet proxyforge_users\n' if table_present[0] else ''
                    return SimpleNamespace(returncode=0, stdout=out, stderr='')
                if args == ['-f', '-']:
                    scripts.append(stdin_text)
                    table_present[0] = 'counter uup_' in (stdin_text or '')
                    return SimpleNamespace(returncode=0, stdout='', stderr='')
                if args[:2] == ['list', 'counters']:
                    if not table_present[0]:
                        return SimpleNamespace(returncode=1, stdout='', stderr='No such file or directory')
                    return SimpleNamespace(
                        returncode=0,
                        stdout='table inet proxyforge_users {\n\tcounter uup_3 {\n\t\tpackets 1 bytes 512\n\t}\n\tcounter udown_3 {\n\t\tpackets 2 bytes 1024\n\t}\n}\n',
                        stderr='',
                    )
                return SimpleNamespace(returncode=1, stdout='', stderr='unexpected')

            mgr = NftUserCounters(Path(td), runner=fake_runner)
            r1 = mgr.sync([3, 9])
            self.assertTrue(r1['ok'])
            persisted = json.loads((Path(td) / 'nft-users.json').read_text(encoding='utf-8'))
            self.assertEqual(persisted['mark_ids'], [3, 9])

            # Simulate host reboot: kernel table vanishes, fresh NftUserCounters loads persisted state!
            table_present[0] = False
            after_reboot = NftUserCounters(Path(td), runner=fake_runner)
            snap = after_reboot.read()
            self.assertTrue(table_present[0])
            self.assertNotEqual(snap['epoch'], r1['epoch'])
            self.assertEqual(snap['totals']['subuser:3']['tx_bytes'], 512)
            self.assertEqual(snap['totals']['subuser:3']['rx_bytes'], 1024)
            self.assertIn('counter uup_9 {}', scripts[-1])


class TieredAgentPayloadTests(unittest.TestCase):
    def test_client_accepts_large_claim_response_and_64k_batch_request(self):
        client = Client('https://controller.example')

        # 200 KiB response (above old 64 KiB cap, below new 512 KiB cap) succeeds!
        large_payload = json.dumps({'job': {'id': 'a' * 32, 'blob': 'x' * 200_000}}).encode('utf-8')
        self.assertGreater(len(large_payload), 65536)
        self.assertLess(len(large_payload), MAX_RESPONSE_BYTES)

        class _FakeResp:
            def __init__(self, body):
                self._bio = io.BytesIO(body)

            def read(self, n=-1):
                return self._bio.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        client.opener = SimpleNamespace(open=lambda req, timeout=15: _FakeResp(large_payload))
        res = client.post('/api/agent/jobs/claim', {'instance_id': 'a' * 32}, 'pfagt_' + 'x' * 43)
        self.assertEqual(res['job']['id'], 'a' * 32)

        # >512 KiB response is rejected cleanly.
        oversized_resp = b'{"x":"' + (b'a' * (MAX_RESPONSE_BYTES + 10)) + b'"}'
        client.opener = SimpleNamespace(open=lambda req, timeout=15: _FakeResp(oversized_resp))
        with self.assertRaises(AgentConnectionError):
            client.post('/api/agent/jobs/claim', {'instance_id': 'a' * 32}, 'pfagt_' + 'x' * 43)

        # Heartbeat still enforces 16 KiB request limit.
        with self.assertRaises(AgentConnectionError):
            client.post('/api/agent/heartbeat', {'pad': 'a' * DEFAULT_REQUEST_LIMIT}, 'pfagt_' + 'x' * 43)

        # Batch upload endpoint accepts 30 KiB payload (below 64 KiB cap) and rejects >64 KiB.
        client.opener = SimpleNamespace(open=lambda req, timeout=15: _FakeResp(b'{"status":"ok"}'))
        ok_batch = client.post('/api/agent/adoptions/secrets', {'instance_id': 'a' * 32, 'blob': 'b' * 30_000}, 'pfagt_' + 'x' * 43)
        self.assertEqual(ok_batch['status'], 'ok')
        with self.assertRaises(AgentConnectionError):
            client.post('/api/agent/adoptions/secrets', {'instance_id': 'a' * 32, 'blob': 'b' * BATCH_REQUEST_LIMIT}, 'pfagt_' + 'x' * 43)

    def test_chunk_adopted_credential_items_splits_without_dropping(self):
        items = [{'source_key': f'adopt-{i:016x}', 'credentials': {'blob': 'k' * 20000}, 'inbound': {}} for i in range(5)]
        batches = _chunk_adopted_credential_items('a' * 32, items, max_bytes=56000)
        self.assertGreaterEqual(len(batches), 3)
        flattened = [item['source_key'] for b in batches for item in b]
        self.assertEqual(flattened, [item['source_key'] for item in items])
        for batch in batches:
            encoded = json.dumps({'instance_id': 'a' * 32, 'items': batch}).encode('utf-8')
            self.assertLessEqual(len(encoded), 56000)


if __name__ == '__main__':
    unittest.main()
