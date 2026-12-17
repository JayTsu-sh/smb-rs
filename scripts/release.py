"""Check version coupling and the contents of the exact release archives."""

import argparse
from email.parser import BytesParser
from pathlib import Path
import re
import tarfile
import tomllib
from zipfile import ZipFile

if __package__:
    from . import registry
else:
    import registry


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version(tag=None):
    workspace = tomllib.loads(Path('Cargo.toml').read_text())['workspace']
    value = workspace['package']['version']
    require(re.fullmatch(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)', value), 'expected X.Y.Z')
    require(tag is None or tag == f'v{value}', f'expected tag v{value}, got {tag}')
    project = tomllib.loads(Path('pyproject.toml').read_text())['project']
    require(project['name'] == 'smb-rs' and project['dynamic'] == ['version'], 'Python version must follow Cargo')
    require(f'## {value}' in Path('CHANGELOG.md').read_text().splitlines(), 'missing release notes')
    public = set()
    for path in Path('crates').glob('*/Cargo.toml'):
        package = tomllib.loads(path.read_text())['package']
        name = package['name']
        require(package['version'] == {'workspace': True}, f'{name}: divergent version')
        if name in ('smb-python', 'smb-tests'):
            require(package['publish'] is False, f'{name} must stay private')
            continue
        public.add(name)
        dep = workspace['dependencies'][path.parent.name]
        require(dep['package'] == name and dep['version'] == '=' + value, f'{name}: stale dependency')
    require(public == set(registry.CRATES), 'unexpected public crate set')
    return value


def check_metadata(data, value):
    meta = BytesParser().parsebytes(data, headersonly=True)
    require(meta['Name'] == 'smb-rs' and meta['Version'] == value, 'wrong Python package/version')
    require(meta['Requires-Python'] == '>=3.11', 'unexpected Python minimum')


def check_archives(directory, value):
    registry.artifacts(directory, value)
    wheels = list(directory.glob('*.whl'))
    require(len(wheels) == 1 and wheels[0].name ==
            f'smb_rs-{value}-cp311-abi3-manylinux_2_28_x86_64.whl', 'wrong wheel platform or ABI')
    with ZipFile(wheels[0]) as wheel:
        check_metadata(wheel.read(f'smb_rs-{value}.dist-info/METADATA'), value)
        for file in ('__init__.py', '_native.abi3.so', '_native.pyi', 'py.typed'):
            require('smb_rs/' + file in wheel.namelist(), f'missing wheel file: {file}')
    with tarfile.open(next(directory.glob('*.tar.gz'))) as archive:
        root = archive.getnames()[0].split('/')[0]
        check_metadata(archive.extractfile(root + '/PKG-INFO').read(), value)
        for file in ('pyproject.toml', 'Cargo.lock', 'python/smb_rs/py.typed'):
            require(f'{root}/{file}' in archive.getnames(), f'missing sdist file: {file}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('version', 'artifacts'))
    parser.add_argument('--tag')
    args = parser.parse_args()
    release = version(args.tag)
    if args.command == 'artifacts':
        check_archives(Path('dist'), release)
    print(f'Validated {args.command} for smb-rs {release}')
