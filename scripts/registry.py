#!/usr/bin/env python3
"""Preflight, publish packaged crates, or verify a flat SMB release directory (3.11+)."""

import argparse
from graphlib import TopologicalSorter
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import tarfile
import time
import tomllib
from urllib.error import HTTPError
from urllib.request import Request, urlopen


CRATES = (
    'smb-rs', 'smb-rs-dtyp', 'smb-rs-dtyp-derive', 'smb-rs-msg',
    'smb-rs-msg-derive', 'smb-rs-fscc', 'smb-rs-rpc', 'smb-rs-transport',
)
API = 'https://crates.io/api/v1/crates'
HEADERS = {'User-Agent': 'smb-rs-release (https://github.com/JayTsu-sh/smb-rs)'}


def dependencies(manifest):
    groups = [('dependencies', 'normal'), ('dev-dependencies', 'dev'),
              ('build-dependencies', 'build')]
    for target, table in [(None, manifest), *manifest.get('target', {}).items()]:
        for section, kind in groups:
            for alias, dep in table.get(section, {}).items():
                if isinstance(dep, str):
                    dep = {'version': dep}
                name = dep.get('package', alias)
                if name in ('smb-tests', 'smb-python') or 'path' in dep or 'git' in dep:
                    raise ValueError(f'non-registry dependency: {name}')
                if name in CRATES and dep['version'] != '=' + manifest['package']['version']:
                    raise ValueError(f'expected an exact release version for {name}')
                yield {
                    'name': name, 'explicit_name_in_toml': alias if alias != name else None,
                    'version_req': dep['version'], 'features': dep.get('features', []),
                    'optional': dep.get('optional', False), 'kind': kind, 'target': target,
                    'default_features': dep.get('default-features', True),
                    'registry': dep.get('registry-index'),
                }


def metadata(name, version, data):
    # Only read files from the actual archive; never extract it or consult a checkout.
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        def text(path):
            member = archive.getmember(f'{name}-{version}/{path}')
            if not member.isfile():
                raise ValueError(f'{name}: expected a file at {path}')
            return archive.extractfile(member).read().decode('utf-8')

        manifest = tomllib.loads(text('Cargo.toml'))
        package = manifest['package']
        if (package['name'], package['version']) != (name, version):
            raise ValueError(f'{name}: packaged name/version mismatch')
        publish = package.get('publish', True)
        if publish is not True and (not publish or 'crates-io' not in publish):
            raise ValueError(f'{name}: crates.io publication disabled')
        readme = package.get('readme')
        return {
            'name': name, 'vers': version, 'deps': list(dependencies(manifest)),
            'features': manifest.get('features', {}), 'badges': {},
            'readme': text(readme) if readme else None, 'readme_file': readme or None,
            'rust_version': package.get('rust-version'), 'license_file': package.get('license-file'),
            **{key: package.get(key, []) for key in ('authors', 'keywords', 'categories')},
            **{key: package.get(key) for key in ('description', 'documentation', 'homepage',
                                                'license', 'repository', 'links')},
        }


def artifacts(directory, version):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('expected a stable X.Y.Z version')
    wheels = sorted(directory.glob('*.whl'))
    sdists = list(directory.glob('*.tar.gz'))
    if (not wheels or any(not p.match(f'smb_rs-{version}-*.whl') for p in wheels)
            or len(sdists) != 1 or sdists[0].name not in
            (f'smb_rs-{version}.tar.gz', f'smb-rs-{version}.tar.gz')):
        raise ValueError('expected smb-rs wheels and one sdist for the release version')
    python = {}
    for path in wheels + sdists:
        with path.open('rb') as stream:
            python[path.name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    paths = {name: directory / f'{name}-{version}.crate' for name in CRATES}
    if set(paths.values()) != set(directory.glob('*.crate')):
        raise ValueError('expected exactly the eight release crates')
    crates = {}
    order = TopologicalSorter()
    for name, path in paths.items():
        data = path.read_bytes()
        info = metadata(name, version, data)
        order.add(name, *(dep['name'] for dep in info['deps'] if dep['name'] in CRATES))
        crates[name] = (info, data)
    return python, {name: crates[name] for name in order.static_order()}


def fetch(url):
    try:
        with urlopen(Request(url, headers=HEADERS), timeout=30) as response:
            result = json.load(response)
            if not isinstance(result, dict):
                raise ValueError(f'invalid registry response from {url}')
            return result
    except HTTPError as error:
        if error.code == 404:
            return None
        raise


def visible(url, wait):
    for attempt in range(31 if wait else 1):
        if attempt:
            time.sleep(5)
        record = fetch(url)
        if record is not None:
            return record
    if wait:
        raise ValueError(f'not visible after polling: {url}')
    return None


def crate_exists(name, version, data, wait):
    time.sleep(1)  # Keep crates.io API requests at most one per second.
    record = visible(f'{API}/{name}/{version}', wait)
    if record is None:
        return False
    if record['version']['checksum'] != hashlib.sha256(data).hexdigest():
        raise ValueError(f'{name} {version}: conflicting crates.io checksum')
    return True


def upload(info, data, token):
    encoded = json.dumps(info, separators=(',', ':')).encode()
    body = struct.pack('<I', len(encoded)) + encoded + struct.pack('<I', len(data)) + data
    request = Request(f'{API}/new', data=body, method='PUT', headers=HEADERS)
    request.add_header('Content-Type', 'application/octet-stream')
    request.add_unredirected_header('Authorization', token)
    time.sleep(1)
    # Never echo request headers, exception details, or server-supplied error text.
    try:
        with urlopen(request, timeout=120) as response:
            result = json.load(response)
            if response.status not in (200, 201) or result.get('errors') or result.get('ok') is False:
                raise ValueError('upload rejected')
    except HTTPError as error:
        raise SystemExit(f"{info['name']}: crates.io upload failed (HTTP {error.code})") from None
    except Exception:
        raise SystemExit(f"{info['name']}: crates.io upload failed; recheck before retrying") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'publish-crates', 'verify'])
    parser.add_argument('--version', required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    version = args.version
    wait = args.command == 'verify'
    python, crates = artifacts(args.artifacts, version)
    pypi = visible(f'https://pypi.org/pypi/smb-rs/{version}/json', wait)
    if pypi is not None:
        remote = {item['filename']: item['digests']['sha256'] for item in pypi['urls']}
        if remote != python or len(remote) != len(pypi['urls']):
            raise ValueError(f'smb-rs {version}: incomplete or conflicting PyPI files')

    # Check every existing version before issuing even the first PUT on a rerun.
    missing = [name for name, (_, data) in crates.items()
               if not crate_exists(name, version, data, wait)]
    if args.command == 'check':
        flags = f'publish_pypi={str(pypi is None).lower()}\npublish_crate={str(bool(missing)).lower()}'
        print(flags)
        if output := os.getenv('GITHUB_OUTPUT'):
            with open(output, 'a', encoding='utf-8') as stream:
                print(flags, file=stream)
    elif args.command == 'publish-crates' and missing:
        token = os.getenv('CARGO_REGISTRY_TOKEN')
        if not token or not token.isascii() or not token.isprintable() or not token.strip():
            raise SystemExit('CARGO_REGISTRY_TOKEN is required')
        for name in missing:
            info, data = crates[name]
            print(f'Publishing {name} {version}', flush=True)
            upload(info, data, token)
            crate_exists(name, version, data, wait=True)
    elif wait:
        print(f'All PyPI and crates.io checksums match {version}')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, OSError, ValueError, tarfile.TarError) as error:
        raise SystemExit(f'registry: {error}') from None
