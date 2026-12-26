"""Pure parsing tests for the local arm64 runtime inventory; no tool invocation."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE_TREE = (ROOT / 'script/native_runtime_inventory.py').exists()
if SOURCE_TREE:
    from script.local_candidate import CandidateError
    from script.native_runtime_inventory import inspect_runtime, parse_load_commands


@unittest.skipUnless(SOURCE_TREE, 'native runtime inventory is source-only')
class NativeRuntimeInventoryTests(unittest.TestCase):
    def test_dependency_install_name_search_path_separated_and_private_path_hidden(self):
        fake = '''/invented/absolute/app:
Load command 0
          cmd LC_LOAD_DYLIB
      cmdsize 56
         name /usr/lib/libz.1.dylib (offset 24)
   current version 1.2.12
Load command 1
          cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
         name /invented/private/path.dylib (offset 24)
   current version 0.1.0
Load command 2
          cmd LC_RPATH
      cmdsize 120
         path /Applications/Xcode.app/Contents/Developer/Toolchains/example (offset 12)
Load command 3
          cmd LC_ID_DYLIB
      cmdsize 56
         name @rpath/example.dylib (offset 24)
Load command 4
          cmd LC_BUILD_VERSION
      cmdsize 32
'''
        result = parse_load_commands(fake)
        self.assertEqual(len(result['dependencies']), 2)
        self.assertEqual(result['dependencies'][0]['declared_current_version'], '1.2.12')
        self.assertEqual(result['dependencies'][1]['command'], 'LC_LOAD_WEAK_DYLIB')
        self.assertEqual(result['dependencies'][1]['reference'], None)
        self.assertEqual(result['install_names'][0]['reference'], '@rpath/example.dylib')
        self.assertEqual(result['search_paths'][0]['kind'], 'developer-toolchain-path')
        self.assertNotIn('/invented/', json.dumps(result))
        self.assertNotIn('/Applications/', json.dumps(result))

    def test_malformed_required_load_command_rejected(self):
        for fake in ('', 'Load command 0\n          cmd LC_RPATH\n',
                     'Load command 0\n          cmd LC_LOAD_DYLIB\n         name /usr/lib/bad\n'):
            with self.subTest(fake=fake), self.assertRaises(CandidateError):
                parse_load_commands(fake)

    def test_nonmac_fails_before_signature_or_exec(self):
        with patch('script.native_runtime_inventory.sys.platform', 'linux'), \
             patch('script.native_runtime_inventory.inspect_candidate', side_effect=AssertionError('no inspect')), \
             patch('subprocess.run', side_effect=AssertionError('no subprocess')):
            with self.assertRaises(CandidateError):
                inspect_runtime(Path('/unused'))


if __name__ == '__main__':
    unittest.main()
