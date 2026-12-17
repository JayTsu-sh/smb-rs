"""Offline registry integration tests: exercise the CLI down to the HTTP boundary."""

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

if __package__:
    from . import registry
else:
    import registry


VERSION = '0.14.0'
PYPI = f'https://pypi.org/pypi/smb-rs/{VERSION}/json'
TOKEN = 'offline-test-token'


def make_crate(directory, name, extra=''):
    root = f'{name}-{VERSION}'
    path = directory / f'{root}.crate'
    manifest = f'[package]\nname="{name}"\nversion="{VERSION}"\nreadme="README.md"\n{extra}'
    with tarfile.open(path, 'w:gz') as archive:
        for filename, content in [('Cargo.toml', manifest), ('README.md', 'packaged readme')]:
            member = tarfile.TarInfo(f'{root}/{filename}')
            member.size = len(content.encode())
            archive.addfile(member, io.BytesIO(content.encode()))
    return path.read_bytes()


def url(name):
    return f'{registry.API}/{name}/{VERSION}'


def record(data):
    return {'version': {'checksum': hashlib.sha256(data).hexdigest()}}


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.directory / 'output'
        self.enterContext(patch.dict(os.environ, {'GITHUB_OUTPUT': str(self.output)}, clear=True))
        self.enterContext(patch.object(registry, 'urlopen', side_effect=self.respond))
        self.sleep = self.enterContext(patch.object(registry.time, 'sleep'))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))
        self.remote = {}
        self.puts = []
        self.delayed = set()
        self.pypi = {'urls': []}
        for suffix in ('-py3-none-any.whl', '.tar.gz'):
            path = self.directory / f'smb_rs-{VERSION}{suffix}'
            path.write_bytes(b'test')
            digest = hashlib.sha256(b'test').hexdigest()
            self.pypi['urls'].append({'filename': path.name, 'digests': {'sha256': digest}})
        self.crates = {name: make_crate(self.directory, name) for name in registry.CRATES}
        self.crates['smb-rs'] = make_crate(self.directory, 'smb-rs', '''
[target.'cfg(windows)'.build-dependencies.smb-msg]
package = "smb-rs-msg"
version = "=0.14.0"
default-features = false
features = ["client"]
''')
        self.crates['smb-rs-msg'] = make_crate(self.directory, 'smb-rs-msg', '''
[dependencies.smb-msg-derive]
package = "smb-rs-msg-derive"
version = "=0.14.0"
''')

    def respond(self, request, timeout):
        endpoint = request.full_url
        if request.get_method() == 'PUT':
            body = request.data
            size, = struct.unpack_from('<I', body)
            info = json.loads(body[4:4 + size])
            length, = struct.unpack_from('<I', body, 4 + size)
            data = body[8 + size:]
            self.puts.append((request, info, length, data))
            self.remote[url(info['name'])] = record(data)
            result = {'ok': True}
        else:
            self.assertFalse(request.has_header('Authorization'))
            if endpoint not in self.remote or endpoint in self.delayed:
                self.delayed.discard(endpoint)
                raise HTTPError(endpoint, 404, 'not found', {}, None)
            result = self.remote[endpoint]
        response = io.BytesIO(json.dumps(result).encode())
        response.status = 200
        return response

    def cli(self, command):
        registry.main([command, '--version', VERSION, '--artifacts', str(self.directory)])

    def test_first_release_and_idempotent_rerun(self):
        self.cli('check')
        self.assertEqual(self.output.read_text(), 'publish_pypi=true\npublish_crate=true\n')
        os.environ['CARGO_REGISTRY_TOKEN'] = TOKEN
        self.cli('publish-crates')
        self.assertEqual(len(self.puts), 8)
        self.remote[PYPI] = self.pypi
        del os.environ['CARGO_REGISTRY_TOKEN']
        self.cli('check')
        self.assertTrue(self.output.read_text().endswith('publish_pypi=false\npublish_crate=false\n'))
        self.cli('publish-crates')
        self.assertEqual(len(self.puts), 8)
        self.delayed.update([PYPI, url('smb-rs')])
        self.cli('verify')
        self.assertFalse(self.delayed)

    def test_partial_resume_aliases_and_exact_bytes(self):
        self.remote[url('smb-rs-rpc')] = record(self.crates['smb-rs-rpc'])
        self.delayed.add(url('smb-rs-msg'))
        os.environ['CARGO_REGISTRY_TOKEN'] = TOKEN
        self.cli('publish-crates')
        self.assertFalse(self.delayed)
        names = [info['name'] for _, info, _, _ in self.puts]
        self.assertNotIn('smb-rs-rpc', names)
        self.assertLess(names.index('smb-rs-msg-derive'), names.index('smb-rs-msg'))
        self.assertLess(names.index('smb-rs-msg'), names.index('smb-rs'))
        for request, info, length, data in self.puts:
            self.assertEqual(request.full_url, f'{registry.API}/new')
            self.assertEqual(request.unredirected_hdrs['Authorization'], TOKEN)
            self.assertEqual(info['readme'], 'packaged readme')
            self.assertEqual(length, len(data))
            self.assertEqual(data, self.crates[info['name']])
            if info['name'] == 'smb-rs':
                self.assertEqual(info['deps'], [{
                    'name': 'smb-rs-msg', 'explicit_name_in_toml': 'smb-msg', 'kind': 'build',
                    'version_req': '=0.14.0', 'features': ['client'], 'target': 'cfg(windows)',
                    'optional': False, 'default_features': False, 'registry': None,
                }])

    def test_conflict_blocks_all_puts(self):
        os.environ['CARGO_REGISTRY_TOKEN'] = TOKEN
        self.remote[url('smb-rs')] = record(b'other')
        for command in ('check', 'publish-crates'):
            with self.assertRaisesRegex(ValueError, 'checksum'):
                self.cli(command)
        self.assertFalse(self.puts)
        self.assertFalse(self.output.exists())

    def test_pypi_set_and_bytes_must_match(self):
        self.remote[PYPI] = self.pypi
        self.pypi['urls'][0]['digests']['sha256'] = 'other'
        with self.assertRaisesRegex(ValueError, 'PyPI'):
            self.cli('verify')
        self.pypi['urls'].pop(0)
        with self.assertRaisesRegex(ValueError, 'PyPI'):
            self.cli('check')

    def test_verify_requires_both_registries_and_bounds_polling(self):
        with self.assertRaisesRegex(ValueError, 'pypi.org'):
            self.cli('verify')
        self.remote[PYPI] = self.pypi
        with self.assertRaisesRegex(ValueError, 'crates.io'):
            self.cli('verify')
        self.assertLess(self.sleep.call_count, 100)

    def test_token_source_and_error_redaction(self):
        os.environ['CARGO_TOKEN'] = TOKEN
        with self.assertRaisesRegex(SystemExit, 'CARGO_REGISTRY_TOKEN'):
            self.cli('publish-crates')
        with patch.object(registry, 'urlopen', side_effect=HTTPError('url', 403, TOKEN, {}, None)):
            with self.assertRaisesRegex(SystemExit, '403') as error:
                registry.upload({'name': 'smb-rs'}, b'test', TOKEN)
        self.assertNotIn(TOKEN, str(error.exception) + self.stdout.getvalue())

    def test_non_404_is_not_absence(self):
        with patch.object(registry, 'urlopen', side_effect=HTTPError('url', 500, '', {}, None)):
            with self.assertRaises(HTTPError):
                self.cli('check')
        self.assertFalse(self.output.exists())

    def test_no_test_support_crates(self):
        make_crate(self.directory, 'smb-tests')
        with self.assertRaisesRegex(ValueError, 'eight'):
            self.cli('check')

    def test_bad_packaged_dependencies_stop_before_registry_access(self):
        for dependency, message in [
            ('smb-tests = "1"', 'non-registry'),
            ('smb = { package = "smb-rs", version = "=0.13.0" }', 'exact release'),
            ('smb = { package = "smb-rs", version = "=0.14.0" }', 'cycle'),
        ]:
            with self.subTest(dependency=dependency):
                make_crate(self.directory, 'smb-rs-msg-derive', '[dependencies]\n' + dependency)
                with self.assertRaisesRegex(ValueError, message):
                    self.cli('publish-crates')
                registry.urlopen.assert_not_called()


if __name__ == '__main__':
    unittest.main()
