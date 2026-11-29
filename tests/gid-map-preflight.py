#!/usr/bin/python3
"""Exercise the domain-creation GID preflight with synthetic namespace maps."""

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / 'overlay/usr/lib/inithooks/bin/domain-controller.py'
package = types.ModuleType('libinithooks')
package.__path__ = []
dialog = types.ModuleType('libinithooks.dialog_wrapper')
dialog.Dialog = object
sys.modules['libinithooks'] = package
sys.modules['libinithooks.dialog_wrapper'] = dialog
spec = importlib.util.spec_from_file_location('domain_controller_preflight', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class GidMapPreflight(unittest.TestCase):
    def check_map(self, template, mapping):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'idmap.ldif'
            gid_map = Path(tmp) / 'gid_map'
            source.write_text(template, encoding='utf-8')
            gid_map.write_text(mapping, encoding='ascii')
            return module.unmapped_provision_gid(source, gid_map)

    def test_standard_unprivileged_map_rejects_samba_default(self):
        self.assertEqual(self.check_map('lowerBound: 3000000\n',
                                        '0 100000 65536\n'), 3000000)

    def test_privileged_extended_and_custom_ranges_are_accepted(self):
        self.assertIsNone(self.check_map('lowerBound: 3000000\n',
                                         '0 0 4294967295\n'))
        self.assertIsNone(self.check_map('lowerBound: 3000000\n',
                                         '0 100000 65536\n3000000 4000000 10\n'))
        self.assertIsNone(self.check_map('lowerBound: 60001\n',
                                         '0 100000 65536\n'))
        self.assertEqual(self.check_map('lowerBound: 65536\n',
                                        '0 100000 65536\n'), 65536)

    def test_unreadable_or_ambiguous_inputs_do_not_invent_a_failure(self):
        self.assertIsNone(self.check_map('lowerBound: 3\nlowerBound: 4\n',
                                         '0 100000 1\n'))
        self.assertIsNone(self.check_map('lowerBound: 3\n', 'bad map\n'))
        self.assertIsNone(module.unmapped_provision_gid('/missing-template',
                                                         '/missing-map'))

    def test_creation_stops_before_resolver_or_domain_mutation(self):
        argv = ['domain-controller.py', '--realm=EXAMPLE.TEST',
                '--domain=EXAMPLE', '--pass-stdin', '--cups-printing=disable']
        result = types.SimpleNamespace(stdout='host\n')
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(module, 'GID_MAP_FAILURE_MARKER', str(Path(tmp) / 'marker')), \
             mock.patch.object(module.sys, 'argv', argv), \
             mock.patch.object(module.sys, 'stdin', io.StringIO('synthetic-password')), \
             mock.patch.object(module, 'TURNKEY_INIT', None), \
             mock.patch.object(module.subprocess, 'run', return_value=result), \
             mock.patch.object(module, 'get_dns_forwarder', return_value='192.0.2.1'), \
             mock.patch.object(module, 'unmapped_provision_gid', return_value=3000000), \
             mock.patch.object(module, 'update_resolvconf') as resolver, \
             mock.patch.object(module, 'rm_f') as remove, \
             contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as stopped:
                module.main()
            self.assertTrue((Path(tmp) / 'marker').is_file())
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn('3000000', stderr.getvalue())
        self.assertIn('privileged container or a virtual machine', stderr.getvalue())
        resolver.assert_not_called()
        remove.assert_not_called()

    def test_marker_write_failure_does_not_hide_preflight_error(self):
        argv = ['domain-controller.py', '--realm=EXAMPLE.TEST',
                '--domain=EXAMPLE', '--pass-stdin', '--cups-printing=disable']
        result = types.SimpleNamespace(stdout='host\n')
        stderr = io.StringIO()
        with mock.patch.object(module.sys, 'argv', argv), \
             mock.patch.object(module.sys, 'stdin', io.StringIO('synthetic-password')), \
             mock.patch.object(module, 'TURNKEY_INIT', None), \
             mock.patch.object(module.subprocess, 'run', return_value=result), \
             mock.patch.object(module, 'get_dns_forwarder', return_value='192.0.2.1'), \
             mock.patch.object(module, 'unmapped_provision_gid', return_value=3000000), \
             mock.patch.object(module, 'GID_MAP_FAILURE_MARKER', '/nonexistent-dir/marker'), \
             contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as stopped:
                module.main()
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn('3000000', stderr.getvalue())

    def test_join_does_not_invoke_creation_preflight(self):
        argv = ['domain-controller.py', '--realm=EXAMPLE.TEST',
                '--domain=EXAMPLE', '--pass-stdin', '--join_ns=192.0.2.5',
                '--hostname=dc2', '--cups-printing=disable']
        result = types.SimpleNamespace(stdout='host\n')
        with mock.patch.object(module.sys, 'argv', argv), \
             mock.patch.object(module.sys, 'stdin', io.StringIO('synthetic-password')), \
             mock.patch.object(module, 'TURNKEY_INIT', None), \
             mock.patch.object(module.subprocess, 'run', return_value=result), \
             mock.patch.object(module, 'get_dns_forwarder', return_value='192.0.2.1'), \
             mock.patch.object(module, 'unmapped_provision_gid') as preflight, \
             mock.patch.object(module, 'update_resolvconf', side_effect=RuntimeError('join reached')):
            with self.assertRaisesRegex(RuntimeError, 'join reached'):
                module.main()
        preflight.assert_not_called()


if __name__ == '__main__':
    unittest.main()
