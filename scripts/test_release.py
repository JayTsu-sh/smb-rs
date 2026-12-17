"""Offline checks for tag and Python distribution identity."""

import unittest

from . import release


class ReleaseTests(unittest.TestCase):
    def test_only_exact_stable_tag(self):
        version = release.version()
        self.assertEqual(release.version('v' + version), version)
        for bad in (version, 'v' + version + '-rc.1', 'v0' + version, 'v' + version + '.1'):
            with self.subTest(tag=bad), self.assertRaises(ValueError):
                release.version(bad)

    def test_metadata_identity(self):
        value = release.version()
        data = f'Name: smb-rs\nVersion: {value}\nRequires-Python: >=3.11\n'.encode()
        release.check_metadata(data, value)
        for field in (b'smb-rs', value.encode(), b'>=3.11'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                release.check_metadata(data.replace(field, b'wrong'), value)
