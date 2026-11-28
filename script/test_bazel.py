#!/usr/bin/env python3
"""Real Bazel acceptance in a disposable copy. Requires network/toolchain cache.

Never modifies the caller's sources. Tests action executions, not timing.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def records(path):
    text = path.read_text()
    decoder = json.JSONDecoder()
    while text.strip():
        value, end = decoder.raw_decode(text.lstrip())
        yield value
        text = text.lstrip()[end:]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool', required=True)
    parser.add_argument('--bazel', default='bazel')
    args = parser.parse_args()
    tool = str(Path(args.tool).resolve())
    repository = Path(__file__).resolve().parents[1]
    bazel = shutil.which(args.bazel)
    if not bazel:
        parser.error('Bazel is required; install the version in .bazelversion')
    with tempfile.TemporaryDirectory(prefix='caf-bazel-test-') as temporary:
        root = Path(temporary)/'project'
        shutil.copytree(repository, root, ignore=shutil.ignore_patterns('.git', 'target', '.caf-bazel', 'bazel-*', '__pycache__', 'node_modules'))
        project = root/'caf-build.toml'
        base = [bazel, '--output_base=' + str(Path(temporary)/'output')]
        count = 0

        def run(command):
            return subprocess.run(command, cwd=root, check=True, text=True, stdout=subprocess.PIPE).stdout

        def generate():
            run([tool, 'bazel', 'generate', '--project', str(project)])

        def build():
            nonlocal count
            count += 1
            log = Path(temporary)/f'execution-{count}.json'
            run(base + ['build', '//:gis_verified', '//:gis_sealed_verified', '--disk_cache=', '--execution_log_json_file=' + str(log)])
            executed = Counter(r.get('mnemonic') for r in records(log) if not r.get('cacheHit', False))
            print(f'build {count}: {dict(executed)}', flush=True)
            return executed

        def no_compile(executed):
            assert not any('Rust' in key for key in executed if key), executed

        try:
            generate()
            first = build()
            assert first['CafTask'] and first['CafPack'] == 2 and first['CafVerify'] == 2, first
            bin_dir = Path(run(base + ['info', 'bazel-bin']).strip())
            hashes = [digest(bin_dir/name) for name in ('gis.caf', 'gis_sealed.caf')]
            warm = build()
            assert not any(warm[k] for k in ('CafTask', 'CafPack', 'CafVerify')), warm
            no_compile(warm)

            # Compare packaging against the traditional CLI with identical WASM.
            gis = root/'examples/gis-demo'
            wasm = run(base + ['cquery', '//examples/gis-demo:wasm', '--output=files']).strip().splitlines()
            assert len(wasm) == 1, wasm
            shutil.copyfile(root/wasm[0], gis/'gis-demo.wasm')
            shutil.copyfile(bin_dir/'gis_wkb/global.wkb', gis/'payload/data/global.wkb')
            for config, expected in zip(('build.toml', 'build-sealed.toml'), hashes):
                output = Path(temporary)/'direct.caf'
                run([tool, 'build', '-c', str(gis/config), '-o', str(output)])
                assert digest(output) == expected

            # A second cold action run, bypassing the disk cache.
            run(base + ['clean'])
            build()
            assert hashes == [digest(bin_dir/name) for name in ('gis.caf', 'gis_sealed.caf')]

            geo = gis/'payload/data/global.geo.json'
            data = json.loads(geo.read_text())
            data['features'][0]['properties']['name'] = 'CAF incremental acceptance'
            geo.write_text(json.dumps(data))
            changed = build()
            assert changed['CafTask'] == 1 and changed['CafPack'] == 2, changed
            no_compile(changed)

            rust = gis/'src/lib.rs'
            rust.write_text(rust.read_text().replace('bad wkb stream magic', 'invalid WKB stream magic'))
            changed = build()
            assert any('Rust' in key for key in changed if key) and changed['CafPack'] == 2, changed
            assert not changed['CafTask'], changed

            wit = gis/'interfaces/gis.wit'
            wit.write_text(wit.read_text() + '\n// incremental acceptance\n')
            changed = build()
            assert changed['CafPack'] == 2 and not changed['CafTask'], changed
            no_compile(changed)

            extra = gis/'payload/new.txt'
            extra.write_text('added payload')
            for operation in ('add', 'rename', 'delete'):
                if operation == 'rename':
                    extra.rename(gis/'payload/renamed.txt')
                    extra = gis/'payload/renamed.txt'
                elif operation == 'delete':
                    extra.unlink()
                generate()
                changed = build()
                assert changed['CafPack'] == 2 and not changed['CafTask'], changed
                no_compile(changed)

            expected = digest(bin_dir/'gis.caf')
            (bin_dir/'gis.caf').unlink()
            build()
            assert digest(bin_dir/'gis.caf') == expected

            # ELF binaries permit trailing bytes. Change declared tool content,
            # then use Bazel directly so frontend synchronization won't undo it.
            staged_tool = root/'.caf-bazel/caf-tool'
            with staged_tool.open('ab') as out:
                out.write(b'\0CAF acceptance tool identity\0')
            changed = build()
            assert changed['CafPack'] == 2 and changed['CafVerify'] == 2, changed
            assert not changed['CafTask'], changed
            no_compile(changed)
            print('PASS: cold/warm, data/Rust/WIT, add/rename/delete, output recovery, tool identity')
        finally:
            subprocess.run(base + ['shutdown'], cwd=root, check=False)


if __name__ == '__main__':
    main()
