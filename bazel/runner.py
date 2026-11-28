# Generated support file: caf-tool bazel (schema 1). Do not edit in generated projects.
"""Stage declared inputs without modifying sources, then invoke caf-tool."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import tomllib


def relative(value):
    path = PurePosixPath(value)
    if not value or path.is_absolute() or '..' in path.parts or '\\' in value or ':' in value:
        raise ValueError(f'unsafe CAF input path: {value!r}')
    if path.as_posix() != value or value == '.':
        raise ValueError(f'noncanonical CAF input path: {value!r}')
    return path


def pack(tool, config, mapping, output, manifest):
    tool, config, output, manifest = map(lambda p: Path(p).resolve(), (tool, config, output, manifest))
    data = tomllib.loads(config.read_text())
    if 'encrypt' in data and not data['encrypt'].get('key_seed'):
        raise ValueError('random encryption is not cacheable; use caf-tool build directly')
    if any('build' in component for component in data.get('components', [])):
        raise ValueError('inline components.build is not allowed; declare a Bazel compilation target')
    paths = data.get('interfaces', []) + [c['path'] for c in data.get('components', [])]
    paths += [p['root'] for p in data.get('payloads', [])]
    for path in paths:
        relative(path)
    specification = json.loads(Path(mapping).read_text())
    entries = specification["files"]
    directories = [relative(p) for p in specification.get("directories", [])]
    destinations = []
    for source, destination in entries:
        path = relative(destination)
        if path == PurePosixPath('build.toml'):
            raise ValueError('input collides with staging config')
        if any(path == old or path in old.parents or old in path.parents for old in destinations):
            raise ValueError(f'overlapping CAF input: {destination}')
        destinations.append(path)
    with tempfile.TemporaryDirectory(prefix='caf-pack-') as temporary:
        root = Path(temporary)
        # Empty payload directories are meaningful too.
        for payload in data.get('payloads', []):
            (root / payload['root']).mkdir(parents=True, exist_ok=True)
        for directory in directories:
            (root / directory).mkdir(parents=True, exist_ok=True)
        for source, destination in entries:
            target = root / destination
            target.parent.mkdir(parents=True, exist_ok=True)
            source = Path(source).resolve(strict=True)
            if source.is_dir():
                shutil.copytree(source, target, dirs_exist_ok=True)
            else:
                shutil.copyfile(source, target)
        staged_config = root / 'build.toml'
        shutil.copyfile(config, staged_config)
        subprocess.run([str(tool), 'build', '-c', str(staged_config), '-o', str(output),
                        '--dump-manifest', str(manifest)], check=True, stdout=subprocess.DEVNULL)


def main():
    if sys.argv[1] == 'pack':
        pack(*sys.argv[2:])
    elif sys.argv[1] == 'verify':
        tool, artifact, report = sys.argv[2:]
        subprocess.run([tool, 'verify', artifact], check=True)
        Path(report).write_text(hashlib.sha256(Path(artifact).read_bytes()).hexdigest() + '\n')
    else:
        raise ValueError('unknown CAF action')


if __name__ == '__main__':
    main()
