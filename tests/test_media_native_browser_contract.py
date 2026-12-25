"""Pure admission/layout checks for the real browser driver, without Chromium."""
import ast
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest import mock
import urllib.parse


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / 'tests/media_native_browser.py'
QUEUE = DRIVER.with_name('encrypted_queue_browser.py')
ALBUM = DRIVER.with_name('album_encrypted_browser.py')


def definitions():
    # Extract the actual stdlib admission functions, keeping this source check
    # independent of test-only Playwright and all product application modules.
    namespace = dict(Path=Path, stat=stat, json=json, re=re, ipaddress=ipaddress,
                     FORMAT='frontiercloud-gin-native-media-browser-v1',
                     hashlib=hashlib, urllib=urllib)
    for path, names in (
        (DRIVER, {'regular', 'read_fixture', 'check_geometry', 'check_native_scroll_evidence', 'digest'}),
        (QUEUE, {'isolated_origin', 'read_queue_fixture'}),
        (ALBUM, {'read_ciphertext'}),
    ):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


class NativeMediaBrowserContractTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.workspace = Path(self.directory.name) / 'fc-native-matrix-example'
        root = self.workspace / 'go-sqlite'
        (root / 'site0/secrets').mkdir(parents=True)
        (root / 'certs').mkdir()
        self.key = root / 'site0/secrets/admin_key'
        self.key.write_text('disposable-test-key-123456')
        self.key.chmod(0o600)
        ca = root / 'certs/ca.pem'
        ca.write_bytes(b'-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n')
        self.path = root / 'media-browser-fixture.json'
        self.value = dict(format='frontiercloud-gin-native-media-browser-v1', database='go-sqlite', nonce='a' * 32,
            origin='https://site0.fleet.invalid', web_cpu_limit=1, web_memory_bytes=512 * 1024**2,
            hosts={f'site{i}.fleet.invalid': f'172.28.{i}.2' for i in range(5)},
            owners={f'{i:032x}': f'https://site{i}.fleet.invalid' + (':8443' if i > 2 else '') for i in range(5)},
            ca_file=str(ca), admin_key_file=str(self.key))
        self.functions = definitions()

    def read(self, queue=False):
        if queue:
            path = self.path.with_name('encrypted-queue-fixture.json')
            path.write_text(json.dumps({field: self.value[field] for field in ('origin', 'hosts', 'admin_key_file')}))
            read = lambda: self.functions['read_queue_fixture'](path)
        else:
            self.path.write_text(json.dumps(self.value))
            read = lambda: self.functions['read_fixture'](self.path, self.workspace)
        if os.name != 'nt':
            return read()
        # Windows does not expose Linux 0600 through chmod/stat. Emulate only
        # this fixture inode's POSIX mode, keeping product admission unchanged;
        # the native Linux gate reads and checks the real mode.
        actual_stat = Path.stat
        def posix_mode(path, *args, **kwargs):
            result = actual_stat(path, *args, **kwargs)
            if path == self.key:
                fields = list(result)
                fields[0] = stat.S_IFREG | 0o600
                return os.stat_result(fields)
            return result
        with mock.patch.object(Path, 'stat', posix_mode):
            return read()

    def test_browser_targets_require_an_explicit_isolated_origin(self):
        origin = self.functions['isolated_origin']
        for value in ('http://127.0.0.1:18080', 'https://127.0.0.1:8443', 'https://business.fixture.test'):
            self.assertEqual(origin(value + '/'), value)
        self.assertEqual(origin('https://127.0.0.1:443'), 'https://127.0.0.1')
        for value in ('', 'https://outside.fixture.test', 'https://site0.fleet.invalid',
                      'http://127.0.0.1:80@outside.fixture.test', 'http://127.0.0.1:80/?query',
                      'https://business.fixture.test/path', 'http://127.0.0.1:65536', 'http://127.0.0.1:0'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                origin(value)

    def test_queue_requires_a_native_handoff_and_its_own_key_and_ca(self):
        fixture, key, ca = self.read(queue=True)
        self.assertEqual(fixture['hosts'], self.value['hosts'])
        self.assertEqual(key, self.key.read_text())
        self.assertEqual(ca, Path(self.value['ca_file']).read_bytes())
        for field, replacement in (('origin', 'https://outside.fixture.test'),
                ('admin_key_file', str(self.workspace / 'foreign-key')),
                ('hosts', {'site0.fleet.invalid': '172.28.0.2'}),
                ('hosts', {**self.value['hosts'], 'site3.fleet.invalid': '203.0.113.8'})):
            original = self.value[field]
            self.value[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.read(queue=True)
            self.value[field] = original
        Path(self.value['ca_file']).write_bytes(b'not a CA')
        with self.assertRaises(ValueError):
            self.read(queue=True)

    def test_album_range_reads_never_forward_a_grant_to_a_foreign_or_logical_url(self):
        request = mock.Mock()
        base = 'https://business.fixture.test'
        path = '/api/v1/media/master-local/' + 'a' * 64
        headers = {'X-Media-Capability': 'fixture-only'}
        payload = bytes(range(48))
        upload = dict(member_id='b' * 32, ciphertext_sha256=hashlib.sha256(payload).hexdigest(), ciphertext_bytes=48)
        grant = dict(source_owner_id=upload['member_id'], source_transport='Local',
                     source_url=path, source_headers=headers, encryption=dict(ciphertext_size=48, chunk_size=16))
        read = self.functions['read_ciphertext']
        for change in (dict(source_url='https://outside.fixture.test' + path),
                       dict(source_url=path + '?file_path=music/example.mp3'), dict(source_owner_id='c' * 32),
                       dict(source_transport='Direct'), dict(source_headers={'Authorization': 'fixture-only'})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                read(request, base, {**grant, **change}, upload)
        request.get.assert_not_called()
        ranges = [(0, 31), (32, 47)]
        request.get.side_effect = [mock.Mock(status=206, headers={'content-range': f'bytes {a}-{b}/48'},
            body=mock.Mock(return_value=payload[a:b+1])) for a, b in ranges]
        self.assertEqual(read(request, base, grant, upload), payload)
        self.assertEqual(request.get.call_args_list, [mock.call(base + path,
            headers={**headers, 'Range': f'bytes={a}-{b}'}, max_redirects=0) for a, b in ranges])

    def test_real_fixture_admission_keeps_exact_owner_and_ca(self):
        value, key, ca_hash = self.read()
        self.assertEqual(value['owners'], self.value['owners'])
        self.assertEqual(key, 'disposable-test-key-123456')
        self.assertRegex(ca_hash, '^[a-f0-9]{64}$')

    def test_foreign_origin_owner_or_ca_is_not_a_native_fixture(self):
        for field, replacement in (('origin', 'https://outside.fixture.test'), ('nonce', 'not-a-nonce'),
            ('ca_file', str(self.workspace / 'other.pem')), ('web_memory_bytes', 1024**3),
            ('owners', {'a' * 32: 'https://site0.fleet.invalid'})):
            with self.subTest(field=field):
                original = self.value[field]
                self.value[field] = replacement
                with self.assertRaises(ValueError):
                    self.read()
                self.value[field] = original

    def test_loopback_or_public_hosts_refused(self):
        for address in ('127.0.0.1', '8.8.8.8', '0.0.0.0', '224.0.0.1'):
            with self.subTest(address=address):
                self.value['hosts']['site1.fleet.invalid'] = address
                with self.assertRaises(ValueError):
                    self.read()

    def test_geometry_requires_wrapping_without_font_reduction_or_clipping(self):
        valid = dict(before='18px', after='18px', whiteSpace='normal', rows=3, glyphsInside=True,
            glyphsInsidePanel=True, scrollWidth=350, clientWidth=350, scrollHeight=64, clientHeight=64)
        self.functions['check_geometry'](valid)
        for change in (dict(after='14px'), dict(rows=1), dict(glyphsInside=False),
            dict(glyphsInsidePanel=False), dict(scrollWidth=400), dict(scrollHeight=100), dict(whiteSpace='nowrap')):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                self.functions['check_geometry']({**valid, **change})

    def test_additional_hook_does_not_replace_the_default_fleet(self):
        source = (ROOT / 'internal/nativeacceptance/native_matrix_real_test.go').read_text(encoding='utf-8')
        hook = source.split('if os.Getenv("FRONTIERCLOUD_TEST_MEDIA_BROWSER") == "1" {', 1)[1].split('\n\tif os.Getenv("FRONTIERCLOUD_TEST_ENCRYPTED_QUEUE_BROWSER")', 1)[0]
        self.assertIn('fleetMediaBrowserGate(t, ctx, e, project, sites, perform)', hook)
        self.assertNotIn('return', hook)
        self.assertIn('kinds := []string{"go-sqlite"}', source)
        self.assertIn('five Web services did not recover idle CPU within 30 seconds', source)
        # The TLS test driver must use normal contexts and an imported actual CA.
        for path in (DRIVER, QUEUE, ALBUM, DRIVER.with_name('artwork_http_cache_browser.py'),
                     DRIVER.with_name('direct_audio_browser_probe.py')):
            driver_source = path.read_text(encoding='utf-8')
            tree = ast.parse(driver_source)
            for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
                for keyword in call.keywords:
                    self.assertNotEqual(keyword.arg, 'ignore_https_errors')
            self.assertNotIn('--ignore-certificate-errors', driver_source)

    def test_tall_lyrics_require_both_real_inputs_and_accessible_unchanged_text(self):
        value = dict(before='31px', after='31px', textLength=84, whiteSpace='normal', rows=8,
            glyphsInside=True, glyphsInsidePanel=False, scrollWidth=374, clientWidth=374,
            scrollHeight=292, clientHeight=292)
        start = dict(native_input_count=1, fontSize='31px', textLength=84,
            glyphTop=10, glyphBottom=292, top=10, bottom=208)
        end = dict(native_input_count=1, fontSize='31px', textLength=84,
            glyphTop=-74, glyphBottom=208, top=10, bottom=208)
        inputs = [dict(mechanism=kind, start=copy.deepcopy(start), end=copy.deepcopy(end)) for kind in ('wheel', 'touch')]
        with self.assertRaises(AssertionError):
            self.functions['check_geometry'](value)
        validate = self.functions['check_native_scroll_evidence']
        validate(value, inputs)
        for field, replacement in (('native_input_count', 0), ('native_input_count', True),
            ('fontSize', '20px'), ('textLength', 40), ('glyphTop', -10)):
            changed = copy.deepcopy(inputs)
            changed[0]['start'][field] = replacement
            with self.subTest(field=field, replacement=replacement), self.assertRaises(AssertionError):
                validate(value, changed)
        changed = copy.deepcopy(inputs)
        changed[1]['end']['glyphBottom'] = 240
        with self.assertRaises(AssertionError):
            validate(value, changed)
        with self.assertRaises(AssertionError):
            validate(value, inputs[:1])
        changed = copy.deepcopy(inputs)
        changed[1]['mechanism'] = 'programmatic-scrollTop'
        with self.assertRaises(AssertionError):
            validate(value, changed)

    def test_browser_waits_are_functions_under_the_real_nonce_csp(self):
        tree = ast.parse(DRIVER.read_text(encoding='utf-8'))
        waits = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr == 'wait_for_function']
        self.assertGreater(len(waits), 10)
        for call in waits:
            self.assertIsInstance(call.args[0], ast.Constant)
            self.assertIn('=>', call.args[0].value)


if __name__ == '__main__':
    unittest.main()
