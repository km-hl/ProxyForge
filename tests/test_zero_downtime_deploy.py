"""Pure stdlib tests for Phase 11 zero-downtime deployment (sing-box@, go-gost API, Caddy reload)."""
import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

from agent import gost_manager, landing_spec, runtime_engine, runtime_spec, self_upgrade


class _CmdResult:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeSystemctl:
    """In-memory systemd state machine tracking every call made to template/legacy units."""

    def __init__(self, *, active_units=None, fail_on_restart=None):
        self.active = set(active_units or ())
        self.enabled = set(active_units or ())
        self.fail_on_restart = set(fail_on_restart or ())
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        cmd = args[0] if args else ''
        if cmd == 'is-active':
            unit = args[-1]
            return _CmdResult(0 if unit in self.active else 3)
        if cmd == 'list-units':
            lines = [f'{u} loaded active running desc' for u in sorted(self.active) if u.startswith('proxyforge-singbox@')]
            return _CmdResult(0, '\n'.join(lines) + ('\n' if lines else ''))
        if cmd == 'enable':
            unit = args[-1]
            self.enabled.add(unit)
            if '--now' in args:
                self.active.add(unit)
            return _CmdResult(0)
        if cmd == 'disable':
            unit = args[-1]
            self.enabled.discard(unit)
            if '--now' in args:
                self.active.discard(unit)
            return _CmdResult(0)
        if cmd == 'stop':
            self.active.discard(args[-1])
            return _CmdResult(0)
        if cmd == 'start':
            unit = args[-1]
            if unit in self.fail_on_restart:
                return _CmdResult(1, stderr='simulated start failure')
            self.active.add(unit)
            return _CmdResult(0)
        if cmd == 'restart':
            unit = args[-1]
            if unit in self.fail_on_restart:
                self.active.discard(unit)
                return _CmdResult(1, stderr='simulated restart failure')
            self.active.add(unit)
            return _CmdResult(0)
        if cmd in ('reset-failed', 'daemon-reload'):
            return _CmdResult(0)
        return _CmdResult(0)


class _FakeBackend:
    """Fake RuntimeEngine backend supporting optional hot-reload and live exe tracking."""

    def __init__(self, profile, *, supports_reload=None, fail_reload=False):
        self.profile = profile
        self._supports_reload = profile.supports_reload if supports_reload is None else supports_reload
        self.fail_reload = fail_reload
        self.running = False
        self.active_release = None
        self.exe_release = None
        self.activate_calls = []
        self.reload_calls = []
        self.hot_synced_releases = set()
        self.stop_calls = 0

    def check(self, release):
        if not (release / self.profile.config_filename).is_file():
            raise ValueError('Runtime configuration check failed')

    def active(self):
        return self.running

    def matches(self, release):
        if not self.running or self.active_release is None:
            return False
        if self.active_release == release:
            return True
        # In RuntimeEngine.apply(), `if self.backend.matches(self.root / current)` is checked on
        # `old_text == new_text`, whereas `activate(new)` runs when config changed. Only mark
        # sibling releases compatible after hot-reload or hot-sync has actually applied them.
        if (
            self.profile.service == runtime_spec.SERVICE_GOST
            and release.parent == self.active_release.parent
            and release.name in self.hot_synced_releases
        ):
            return True
        return False

    def _running_exe_release(self):
        if self.running and self.exe_release:
            return self.exe_release
        return None

    def activate(self, release):
        self.activate_calls.append(release.name)
        self.running = True
        self.active_release = release
        self.exe_release = 'releases/' + release.name

    def reload(self, release):
        self.reload_calls.append(release.name)
        if not self._supports_reload or not self.running or self.fail_reload:
            raise runtime_engine.HotReloadUnavailable('reload unavailable')
        self.active_release = release
        self.hot_synced_releases.add(release.name)

    def stop(self):
        self.stop_calls += 1
        self.running = False
        self.active_release = None
        self.exe_release = None


def _fake_downloader(binary_name):
    def _dl(directory, _arch, _guard=lambda: None):
        binary = directory / binary_name
        binary.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        binary.chmod(0o755)
    return _dl


def _ss_node(node_id, port, password=None, *, outbound_mode='direct', extra=None):
    node = {
        'node_id': node_id,
        'protocol': 'ss2022',
        'name': f'SS-{port}',
        'server': '203.0.113.10',
        'listen_port': port,
        'method': '2022-blake3-aes-128-gcm',
        'password': password or base64.b64encode(f'pass-{port:011d}'.encode()).decode(),
        'outbound_mode': outbound_mode,
    }
    if extra:
        node.update(extra)
    return node


def _landing_job(job_id, spec, *, generation=1):
    payload = {
        'deployment_id': 'a' * 32,
        'revision': generation,
        'spec_hash': runtime_spec.spec_hash(spec),
    }
    return {
        'id': job_id,
        'type': 'landing.apply',
        'payload': payload,
        'deployment': spec,
        'deployment_revision': runtime_spec.revision(job_id, 'landing.apply', payload),
    }


def _gost_job(job_id, deployment, *, generation=1):
    payload = {
        'deployment_id': 'b' * 32,
        'revision': generation,
        'spec_hash': runtime_spec.spec_hash(deployment),
    }
    return {
        'id': job_id,
        'type': 'gost.apply',
        'payload': payload,
        'deployment': deployment,
        'deployment_revision': runtime_spec.revision(job_id, 'gost.apply', payload),
    }


class SplitRuntimeConfigsTest(unittest.TestCase):
    def test_splits_multi_port_chain_and_shared_listener(self):
        primary = {
            **_ss_node('p1', 12201),
            'extra_nodes': [
                _ss_node(
                    'p2',
                    12202,
                    outbound_mode='chain',
                    extra={
                        'outbound_hops': [
                            {'kind': 'socks5', 'server': '198.51.100.5', 'port': 1080, 'username': 'u1'},
                            {'kind': 'ss', 'server': '198.51.100.6', 'port': 8388, 'method': 'aes-256-gcm'},
                        ],
                        'resolved_outbound_hops': [
                            {'type': 'socks5', 'server': '198.51.100.5', 'port': 1080, 'username': 'u1', 'password': 'pw1'},
                            {'type': 'ss', 'server': '198.51.100.6', 'port': 8388, 'method': 'aes-256-gcm', 'password': 'pw2'},
                        ],
                    },
                ),
                # Reality primary + shared-port guest on TCP 443
                {
                    'node_id': 'r1',
                    'protocol': 'reality',
                    'name': 'R1',
                    'server': '203.0.113.10',
                    'listen_port': 443,
                    'tls_mode': 'reality',
                    'domain': 'www.amazon.com',
                    'uuid': '11111111-1111-4111-8111-111111111111',
                    'reality_private_key': base64.urlsafe_b64encode(b'\x11' * 32).decode().rstrip('='),
                    'reality_public_key': base64.urlsafe_b64encode(b'\x22' * 32).decode().rstrip('='),
                    'reality_short_ids': ['a1b2c3d4'],
                    'outbound_mode': 'direct',
                },
                {
                    'node_id': 'r2',
                    'protocol': 'reality',
                    'name': 'R2-shared',
                    'server': '203.0.113.10',
                    'listen_port': 443,
                    'tls_mode': 'reality',
                    'domain': 'www.amazon.com',
                    'uuid': '22222222-2222-4222-8222-222222222222',
                    'reality_private_key': base64.urlsafe_b64encode(b'\x11' * 32).decode().rstrip('='),
                    'reality_public_key': base64.urlsafe_b64encode(b'\x22' * 32).decode().rstrip('='),
                    'reality_short_ids': ['a1b2c3d4'],
                    'outbound_mode': 'direct',
                    'outbound_strategy': 'ipv6_only',
                },
            ],
        }
        parts = landing_spec.split_runtime_configs(primary)
        self.assertEqual(sorted(parts), ['shadowsocks-12201', 'shadowsocks-12202', 'vless-443'])

        # 12201 has only its inbound and direct outbound (no chain hops)
        c1 = parts['shadowsocks-12201']
        self.assertEqual(len(c1['inbounds']), 1)
        self.assertEqual(c1['inbounds'][0]['listen_port'], 12201)
        self.assertEqual([o['tag'] for o in c1['outbounds']], ['direct'])

        # 12202 pulls BOTH chained hop outbounds transitively via detour
        c2 = parts['shadowsocks-12202']
        out_tags2 = {o['tag'] for o in c2['outbounds']}
        self.assertIn('out-node-p2-h1', out_tags2)
        self.assertIn('out-node-p2-h2', out_tags2)
        self.assertTrue(any('detour' in o for o in c2['outbounds']))

        # Shared TCP 443 listener stays in ONE instance with both users and ipv6_only outbound
        cr = parts['vless-443']
        self.assertEqual(len(cr['inbounds']), 1)
        self.assertEqual(len(cr['inbounds'][0]['users']), 2)
        self.assertTrue(any('auth_user' in r for r in cr['route']['rules']))

    def test_trojan_utls_fingerprint_validation_and_projection(self):
        self.assertIn('fingerprint', landing_spec.CLIENT_METADATA_ONLY_FIELDS)
        landing_spec.validate_settings(
            {
                'name': 'Tr-HK',
                'server': 'hk.example.com',
                'listen_port': 8443,
                'tls_mode': 'acme_http',
                'domain': 'hk.example.com',
                'fingerprint': 'safari',
            },
            protocol='trojan',
        )
        with self.assertRaises(ValueError):
            landing_spec.validate_settings(
                {
                    'name': 'Tr-Bad',
                    'server': 'hk.example.com',
                    'listen_port': 8443,
                    'tls_mode': 'acme_http',
                    'domain': 'hk.example.com',
                    'fingerprint': 'not-a-valid-fp',
                },
                protocol='trojan',
            )
        proj = landing_spec.client_node('d' * 32, 'a' * 32, {
            'protocol': 'trojan',
            'name': 'Tr-HK',
            'server': 'hk.example.com',
            'listen_port': 8443,
            'tls_mode': 'acme_http',
            'domain': 'hk.example.com',
            'password': 'secret-password-1234',
            'fingerprint': 'firefox',
        })
        self.assertEqual(proj['client-fingerprint'], 'firefox')
        proj_default = landing_spec.client_node('d' * 32, 'a' * 32, {
            'protocol': 'trojan',
            'name': 'Tr-HK-Default',
            'server': 'hk.example.com',
            'listen_port': 8443,
            'tls_mode': 'acme_http',
            'domain': 'hk.example.com',
            'password': 'secret-password-1234',
        })
        self.assertEqual(proj_default['client-fingerprint'], 'chrome')

    def test_domain_proxy_outbound_sets_rewrite_ttl_while_ip_and_direct_do_not(self):
        primary = {
            **_ss_node('d1', 12201, extra={'outbound_strategy': 'prefer_ipv4'}),
            'extra_nodes': [
                _ss_node(
                    'd2',
                    12202,
                    outbound_mode='ss',
                    extra={
                        'outbound_server': '198.51.100.20',
                        'outbound_port': 50001,
                        'outbound_method': '2022-blake3-aes-128-gcm',
                        'outbound_password': base64.b64encode(b'0123456789abcdef').decode(),
                        'outbound_strategy': 'prefer_ipv4',
                    },
                ),
                _ss_node(
                    'd3',
                    12204,
                    outbound_mode='ss',
                    extra={
                        'outbound_server': 'ddns-a.example.com',
                        'outbound_port': 52535,
                        'outbound_method': '2022-blake3-aes-128-gcm',
                        'outbound_password': base64.b64encode(b'abcdef0123456789').decode(),
                        'outbound_strategy': 'prefer_ipv4',
                    },
                ),
                _ss_node(
                    'd4',
                    12205,
                    outbound_mode='ss',
                    extra={
                        'outbound_server': 'ddns-b.example.com',
                        'outbound_port': 47303,
                        'outbound_method': '2022-blake3-aes-128-gcm',
                        'outbound_password': base64.b64encode(b'fedcba9876543210').decode(),
                    },
                ),
                _ss_node(
                    'd5',
                    12206,
                    outbound_mode='chain',
                    extra={
                        'outbound_strategy': 'prefer_ipv6',
                        'outbound_hops': [
                            {'kind': 'socks5', 'server': 'hop1.example.com', 'port': 1080},
                            {'kind': 'ss', 'server': 'hop2.example.com', 'port': 8388, 'method': 'aes-256-gcm'},
                        ],
                        'resolved_outbound_hops': [
                            {'type': 'socks5', 'server': 'hop1.example.com', 'port': 1080},
                            {'type': 'ss', 'server': 'hop2.example.com', 'port': 8388, 'method': 'aes-256-gcm', 'password': 'pw2'},
                        ],
                    },
                ),
            ],
        }
        parts = landing_spec.split_runtime_configs(primary)
        # Direct outbound keeps strategy without rewrite_ttl
        outs1 = {o['tag']: o for o in parts['shadowsocks-12201']['outbounds']}
        out1 = outs1.get('out-primary') or outs1['direct']
        self.assertEqual(out1['domain_resolver'], {'server': 'local', 'strategy': 'prefer_ipv4'})
        # Static IP proxy outbound keeps strategy without rewrite_ttl
        out2 = {o['tag']: o for o in parts['shadowsocks-12202']['outbounds']}['out-node-d2']
        self.assertEqual(out2['domain_resolver'], {'server': 'local', 'strategy': 'prefer_ipv4'})
        # Domain proxy outbound WITH strategy adds rewrite_ttl=60
        out3 = {o['tag']: o for o in parts['shadowsocks-12204']['outbounds']}['out-node-d3']
        self.assertEqual(out3['domain_resolver'], {'server': 'local', 'strategy': 'prefer_ipv4', 'rewrite_ttl': 60})
        self.assertIn('dns', parts['shadowsocks-12204'])
        # Domain proxy outbound WITHOUT strategy still gets rewrite_ttl=60 + local dns
        out4 = {o['tag']: o for o in parts['shadowsocks-12205']['outbounds']}['out-node-d4']
        self.assertEqual(out4['domain_resolver'], {'server': 'local', 'rewrite_ttl': 60})
        self.assertIn('dns', parts['shadowsocks-12205'])
        # Chain hop 1 (direct dialed domain) gets rewrite_ttl=60; hop 2 (detour) stays clean
        outs5 = {o['tag']: o for o in parts['shadowsocks-12206']['outbounds']}
        self.assertEqual(outs5['out-node-d5-h1']['domain_resolver'], {'server': 'local', 'strategy': 'prefer_ipv6', 'rewrite_ttl': 60})
        self.assertNotIn('domain_resolver', outs5['out-node-d5-h2'])


class SingboxInstanceManagerTest(unittest.TestCase):
    def test_lease_loss_stops_further_instance_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctl = _FakeSystemctl()
            backend = _FakeBackend(runtime_engine.SINGBOX_PROFILE)
            engine = runtime_engine.RuntimeEngine(root, backend, 'amd64', _fake_downloader('sing-box'))
            mgr = runtime_engine.SingboxInstanceManager(root, backend=backend, systemctl_runner=ctl, probe_tcp=False)
            mgr.ensure_template_unit = lambda: None
            mgr._existing_disk_instances = lambda: {'node-a': '', 'node-b': ''}
            mgr.active_instances = lambda: set()
            mgr._unit_active = lambda _: False

            def guard():
                if ctl.calls:
                    raise runtime_engine.RuntimeCancelled()

            for action, expected in [('singbox.stop', 'stop'), ('singbox.restart', 'reset-failed')]:
                ctl.calls.clear()
                with self.assertRaises(runtime_engine.RuntimeCancelled):
                    mgr.control_all(action, engine, {'id': 'a' * 32}, guard=guard)
                self.assertEqual([cmd[0] for cmd in ctl.calls], [expected])

    def test_add_edit_remove_never_restarts_unchanged_peers_and_cuts_over_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'runtime'
            ctl = _FakeSystemctl(active_units={runtime_engine.UNIT})
            backend = _FakeBackend(runtime_engine.SINGBOX_PROFILE)
            engine = runtime_engine.RuntimeEngine(
                root, backend, 'amd64', downloader=_fake_downloader('sing-box')
            )
            # On Windows without symlink privileges, pre-seed a pointer helper so the pure
            # SingboxInstanceManager reconciliation state machine is still verified on every OS!
            if os.name != 'posix':
                rel_dir = root / 'releases' / ('0' * 32)
                rel_dir.mkdir(parents=True, exist_ok=True)
                _fake_downloader('sing-box')(rel_dir, 'amd64')
                (rel_dir / 'release.json').write_text(json.dumps({'version': runtime_spec.RELEASE['version']}), encoding='utf-8')
                engine.pointer = lambda name: ('releases/' + '0' * 32) if name == 'current' else None

            mgr = runtime_engine.SingboxInstanceManager(
                root, backend=backend, systemctl_runner=ctl, probe_tcp=False
            )
            coord = runtime_engine.RuntimeCoordinator(
                {runtime_spec.SERVICE_SINGBOX: engine}, singbox_instances=mgr
            )

            # 1. Initial deploy of 12201 + 12202 cuts over legacy proxyforge-singbox.service
            old_umask = os.umask(0o077) if os.name == 'posix' else None
            try:
                spec1 = {**_ss_node('n1', 12201), 'extra_nodes': [_ss_node('n2', 12202)]}
                res1 = coord.apply(_landing_job('1' * 32, spec1, generation=1))
            finally:
                if old_umask is not None:
                    os.umask(old_umask)
            if os.name == 'posix':
                # Must stay traversable by unprivileged proxyforge-singbox even under systemd UMask=0077
                self.assertEqual((root / 'bin').stat().st_mode & 0o777, 0o755)
            self.assertEqual(res1['status'], 'success')
            self.assertTrue(res1['output']['running'])
            self.assertNotIn(runtime_engine.UNIT, ctl.active)
            self.assertEqual(ctl.active, {
                'proxyforge-singbox@shadowsocks-12201.service',
                'proxyforge-singbox@shadowsocks-12202.service',
            })

            # 2. Add port 12203 -> ONLY 12203 is restarted; 12201 and 12202 are NEVER touched!
            ctl.calls.clear()
            spec2 = {**_ss_node('n1', 12201), 'extra_nodes': [_ss_node('n2', 12202), _ss_node('n3', 12203)]}
            res2 = coord.apply(_landing_job('2' * 32, spec2, generation=2))
            self.assertEqual(res2['status'], 'success')
            restarted = [c[1] for c in ctl.calls if c[0] in ('restart', 'stop', 'disable')]
            self.assertEqual(restarted, ['proxyforge-singbox@shadowsocks-12203.service'])
            self.assertEqual(len(ctl.active), 3)

            # 3. Modify port 12202 password -> ONLY 12202 restarts; 12201 & 12203 untouched!
            ctl.calls.clear()
            n2_mod = _ss_node('n2', 12202, password=base64.b64encode(b'new-pass-12202!!').decode())
            spec3 = {**_ss_node('n1', 12201), 'extra_nodes': [n2_mod, _ss_node('n3', 12203)]}
            res3 = coord.apply(_landing_job('3' * 32, spec3, generation=3))
            self.assertEqual(res3['status'], 'success')
            restarted = [c[1] for c in ctl.calls if c[0] in ('restart', 'stop', 'disable')]
            self.assertEqual(restarted, ['proxyforge-singbox@shadowsocks-12202.service'])

            # 4. Remove port 12203 -> ONLY 12203 disabled/stopped; 12201 & 12202 untouched!
            ctl.calls.clear()
            spec4 = {**_ss_node('n1', 12201), 'extra_nodes': [n2_mod]}
            res4 = coord.apply(_landing_job('4' * 32, spec4, generation=4))
            self.assertEqual(res4['status'], 'success')
            touched = [c[-1] for c in ctl.calls if c[0] in ('restart', 'stop', 'disable')]
            self.assertEqual(touched, ['proxyforge-singbox@shadowsocks-12203.service'])
            self.assertFalse((root / 'instances' / 'shadowsocks-12203').exists())
            self.assertEqual(ctl.active, {
                'proxyforge-singbox@shadowsocks-12201.service',
                'proxyforge-singbox@shadowsocks-12202.service',
            })

            # 5. Failure starting new port 12204 rolls back ONLY 12204, leaving 12201 & 12202 alive!
            ctl.calls.clear()
            ctl.fail_on_restart.add('proxyforge-singbox@shadowsocks-12204.service')
            spec5 = {**_ss_node('n1', 12201), 'extra_nodes': [n2_mod, _ss_node('n4', 12204)]}
            with self.assertRaises(ValueError):
                coord.apply(_landing_job('5' * 32, spec5, generation=5))
            self.assertFalse((root / 'instances' / 'shadowsocks-12204').exists())
            self.assertEqual(ctl.active, {
                'proxyforge-singbox@shadowsocks-12201.service',
                'proxyforge-singbox@shadowsocks-12202.service',
            })
            self.assertFalse(any('12201' in ' '.join(c) or '12202' in ' '.join(c)
                                 for c in ctl.calls if c[0] in ('restart', 'stop', 'disable')))

            # 6. Pre-check failure touches ZERO live units
            ctl.calls.clear()
            mgr._check_instance_config = lambda _b, _p: (_ for _ in ()).throw(ValueError('Runtime configuration check failed'))
            with self.assertRaisesRegex(ValueError, 'configuration check failed'):
                coord.apply(_landing_job('6' * 32, {**_ss_node('n1', 12201), 'extra_nodes': [n2_mod, _ss_node('n5', 12205)]}, generation=6))
            self.assertFalse(any(c[0] in ('restart', 'stop', 'disable', 'enable') for c in ctl.calls))

            # 7. singbox.stop / start control all instances cleanly
            stop_job = {
                'id': '7' * 32,
                'type': 'singbox.stop',
                'payload': {},
                'deployment_revision': runtime_spec.revision('7' * 32, 'singbox.stop', {}),
            }
            stop_res = coord.apply(stop_job)
            self.assertFalse(stop_res['output']['running'])
            self.assertEqual(ctl.active, set())

            start_job = {
                'id': '8' * 32,
                'type': 'singbox.start',
                'payload': {},
                'deployment_revision': runtime_spec.revision('8' * 32, 'singbox.start', {}),
            }
            start_res = coord.apply(start_job)
            self.assertTrue(start_res['output']['running'])
            self.assertEqual(len(ctl.active), 2)


class GostApiHotReloadTest(unittest.TestCase):
    def test_render_rejects_non_loopback_api_addr_and_sync_issues_minimal_diffs(self):
        with self.assertRaises(ValueError):
            gost_manager.render_gost_config(
                {'forwards': []},
                api_config={'addr': '0.0.0.0:18080', 'auth': {'username': 'pf', 'password': 'x' * 24}},
            )

        api_cfg = {'addr': '127.0.0.1:18081', 'auth': {'username': 'pf', 'password': 'secretpassword123456'}}
        old_cfg = gost_manager.render_gost_config(
            {
                'forwards': [
                    {'id': 'f1', 'name': 'one', 'listen_port': 10001, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.1:443'}]},
                    {'id': 'f2', 'name': 'two', 'listen_port': 10002, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.2:443'}]},
                ],
            },
            metrics_addr='127.0.0.1:18000',
            api_config=api_cfg,
        )
        new_cfg = gost_manager.render_gost_config(
            {
                'forwards': [
                    {'id': 'f1', 'name': 'one', 'listen_port': 10001, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.1:443'}]},
                    {'id': 'f3', 'name': 'three', 'listen_port': 10003, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.3:443'}]},
                ],
            },
            metrics_addr='127.0.0.1:18000',
            api_config=api_cfg,
        )

        requests_seen = []

        class _Resp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *_a): return False
            def read(self, _n=-1): return b'{"code":0}'

        class _Opener:
            def open(self, req, timeout=5.0):
                requests_seen.append((req.get_method(), req.full_url, req.get_header('Authorization'), req.data))
                return _Resp()

        summary = gost_manager.sync_gost_via_api(api_cfg, old_cfg, new_cfg, opener=_Opener())
        self.assertEqual(summary['services_deleted'], 1)
        self.assertEqual(summary['services_added'], 1)
        self.assertEqual(summary['services_updated'], 0)
        # Unchanged f1 was NEVER touched
        self.assertEqual([(m, u.split('/config/', 1)[1]) for m, u, _, _ in requests_seen], [
            ('DELETE', 'services/fwd_f2_tcp'),
            ('POST', 'services'),
        ])
        self.assertTrue(all(auth and auth.startswith('Basic ') for _, _, auth, _ in requests_seen))

    @unittest.skipUnless(os.name == 'posix', 'RuntimeEngine symlink transactions require POSIX filesystem')
    def test_coordinator_hot_reloads_gost_without_restart_and_preserves_metrics_epoch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'gost'
            backend = _FakeBackend(runtime_engine.GOST_PROFILE)
            engine = runtime_engine.RuntimeEngine(
                root, backend, 'amd64', downloader=_fake_downloader('gost'), profile=runtime_engine.GOST_PROFILE
            )
            api_calls = []

            def fake_sync(old_c, new_c):
                api_calls.append((len(old_c.get('services', [])), len(new_c.get('services', []))))
                backend.hot_synced_releases.add('b' * 32)
                return {'ok': True}

            coord = runtime_engine.RuntimeCoordinator(
                {runtime_spec.SERVICE_GOST: engine}, gost_api_sync=fake_sync
            )

            # 1. First deploy cold-starts go-gost and creates persistent api.json
            dep1 = {'forwards': [{'id': 'f1', 'name': 'a', 'listen_port': 10001, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.1:443'}]}]}
            r1 = coord.apply(_gost_job('a' * 32, dep1, generation=1))
            self.assertEqual(r1['status'], 'success')
            self.assertEqual(len(backend.activate_calls), 1)
            self.assertEqual(len(api_calls), 0)
            epoch1 = json.loads((root / 'metrics.json').read_text(encoding='utf-8'))['epoch']
            self.assertTrue((root / 'api.json').is_file())

            # 2. Second deploy adds f2 -> HOT SYNC via Web API, ZERO restart, SAME epoch!
            dep2 = {'forwards': [
                {'id': 'f1', 'name': 'a', 'listen_port': 10001, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.1:443'}]},
                {'id': 'f2', 'name': 'b', 'listen_port': 10002, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.2:443'}]},
            ]}
            r2 = coord.apply(_gost_job('b' * 32, dep2, generation=2))
            self.assertEqual(r2['status'], 'success')
            self.assertEqual(len(backend.activate_calls), 1)  # NO RESTART!
            self.assertEqual(api_calls, [(1, 2)])
            epoch2 = json.loads((root / 'metrics.json').read_text(encoding='utf-8'))['epoch']
            self.assertEqual(epoch2, epoch1)

            # 3. Third deploy where Web API fails -> gracefully falls back to restart + new epoch
            def failing_sync(_old_c, _new_c):
                raise OSError('api refused')

            coord._gost_api_sync = failing_sync
            dep3 = {'forwards': dep2['forwards'] + [
                {'id': 'f3', 'name': 'c', 'listen_port': 10003, 'protocol': 'tcp', 'targets': [{'addr': '198.51.100.3:443'}]},
            ]}
            r3 = coord.apply(_gost_job('c' * 32, dep3, generation=3))
            self.assertEqual(r3['status'], 'success')
            self.assertEqual(len(backend.activate_calls), 2)
            epoch3 = json.loads((root / 'metrics.json').read_text(encoding='utf-8'))['epoch']
            self.assertNotEqual(epoch3, epoch1)


class CaddyReloadAndPruneTest(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'RuntimeEngine symlink transactions require POSIX filesystem')
    def test_caddy_uses_reload_without_restart_and_preserves_live_exe_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'caddy'
            backend = _FakeBackend(runtime_engine.CADDY_PROFILE)
            engine = runtime_engine.RuntimeEngine(
                root, backend, 'amd64', downloader=_fake_downloader('caddy'), profile=runtime_engine.CADDY_PROFILE
            )

            def _caddy_job(jid, body):
                payload = {'caddyfile': body}
                return {
                    'id': jid,
                    'type': 'caddy.apply',
                    'payload': payload,
                    'deployment_revision': runtime_spec.revision(jid, 'caddy.apply', payload),
                }

            # Initial start uses activate()
            engine.apply(_caddy_job('1' * 32, '{\n\tadmin off\n}\nhttps://a.example.com:18001 {\n\tbind 127.0.0.1\n}\n'))
            self.assertEqual(len(backend.activate_calls), 1)
            self.assertEqual(len(backend.reload_calls), 0)
            first_exe_dir = root / backend.exe_release

            # Two consecutive reloads -> ZERO additional activate() calls, AND first_exe_dir preserved!
            engine.apply(_caddy_job('2' * 32, '{\n\tadmin off\n}\nhttps://a.example.com:18001 {\n\tbind 127.0.0.1\n}\nhttps://b.example.com:18002 {\n\tbind 127.0.0.1\n}\n'))
            engine.apply(_caddy_job('3' * 32, '{\n\tadmin off\n}\nhttps://a.example.com:18001 {\n\tbind 127.0.0.1\n}\nhttps://c.example.com:18003 {\n\tbind 127.0.0.1\n}\n'))
            self.assertEqual(len(backend.activate_calls), 1)
            self.assertEqual(len(backend.reload_calls), 2)
            self.assertTrue(first_exe_dir.is_dir())

            # Reload failure falls back to activate()
            backend.fail_reload = True
            engine.apply(_caddy_job('4' * 32, '{\n\tadmin off\n}\nhttps://d.example.com:18004 {\n\tbind 127.0.0.1\n}\n'))
            self.assertEqual(len(backend.activate_calls), 2)

    def test_singbox_instance_template_name_is_old_self_upgrade_compatible(self):
        # Must contain NO '@' so pre-Phase-11 live Agents accept package.tar.gz silently!
        self.assertRegex(
            self_upgrade.SINGBOX_TEMPLATE_SOURCE,
            r'^(?:[A-Za-z0-9_.-]+\.(?:py|json|sh|service|socket|md)|LICENSE)$',
        )
        template_file = Path(__file__).resolve().parents[1] / 'agent' / self_upgrade.SINGBOX_TEMPLATE_SOURCE
        content = template_file.read_text(encoding='utf-8')
        self.assertIn('GOMEMLIMIT=48MiB', content)
        self.assertIn('GOGC=20', content)
        self.assertIn('CAP_NET_ADMIN', content)
        self.assertIn('instances/%i/config.json', content)


if __name__ == '__main__':
    unittest.main()
