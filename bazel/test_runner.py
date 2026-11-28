"""Boundary tests for sandbox staging; independent of Bazel downloads."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('caf_runner', Path(__file__).with_name('runner.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def test_path_validation(self):
        for path in ('', '.', '../x', '/x', './x', 'a//b', 'a/../b', 'C:x', 'a\\b'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                runner.relative(path)
        self.assertEqual(str(runner.relative('payload/中文 空格')), 'payload/中文 空格')

    def test_random_encryption_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / 'build.toml'
            config.write_text('name="test"\nversion="1"\n[encrypt]\nrecipients=[]\n')
            with self.assertRaisesRegex(ValueError, 'random encryption'):
                runner.pack('/not/a/tool', config, root/'mapping', root/'output', root/'manifest')

    def test_hidden_compile_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root/'build.toml'
            config.write_text('name="test"\nversion="1"\n[[components]]\npath="a.wasm"\n[components.build]\ncommand="must-not-run"\n')
            with self.assertRaisesRegex(ValueError, 'inline components.build'):
                runner.pack('/not/a/tool', config, root/'mapping', root/'output', root/'manifest')

    def test_overlap_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / 'build.toml'
            config.write_text('name="test"\nversion="1"\n')
            mapping = root / 'mapping.json'
            for destinations in [('x', 'x/y'), ('x/y', 'x'), ('build.toml',), ('../x',)]:
                mapping.write_text(json.dumps({'files': [['missing', p] for p in destinations]}))
                with self.subTest(destinations=destinations), self.assertRaises(ValueError):
                    runner.pack('/not/a/tool', config, mapping, root/'output', root/'manifest')

    @unittest.skipUnless(os.environ.get('CAF_TEST_TOOL'), 'set CAF_TEST_TOOL for real pack/verify tests')
    def test_pack_matches_direct_build_and_preserves_inputs(self):
        tool = str(Path(os.environ['CAF_TEST_TOOL']).resolve())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'payload/empty').mkdir(parents=True)
            source = root/'payload/中文 空格.txt'
            source.write_text('CAF incremental build\n')
            mapping = root/'mapping.json'
            mapping.write_text(json.dumps({'files': [[str(source), 'payload/中文 空格.txt']], 'directories': ['payload/empty']}))
            config = root/'build.toml'
            config.write_text('name="test"\nversion="1"\n[[payloads]]\nname="main"\nroot="payload"\n')
            for sealed in (False, True):
                if sealed:
                    config.write_text(config.read_text() + '\n[encrypt]\nkey_seed="' + '01'*32 + '"\nrecipients=["04740ad157fd924f089970cf52b83472148b654cf1f9ce98a36a6d5fbefa1e157b225aa452ba27dd0804f0fb8817811d2eca8d69283e5701b696242d914a5b4100"]\n')
                before = source.read_bytes(), source.stat().st_mtime_ns
                runner.pack(tool, config, mapping, root/'bazel.caf', root/'manifest.json')
                subprocess.run([tool, 'build', '-c', str(config), '-o', str(root/'direct.caf')], check=True, stdout=subprocess.DEVNULL)
                self.assertEqual((root/'bazel.caf').read_bytes(), (root/'direct.caf').read_bytes())
                subprocess.run([tool, 'verify', str(root/'bazel.caf')], check=True)
                self.assertEqual(before, (source.read_bytes(), source.stat().st_mtime_ns))


if __name__ == '__main__':
    unittest.main()
