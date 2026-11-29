#!/usr/bin/python3
"""Check the app-owned login snippets against a terminal and service states."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLEAR = ROOT / 'overlay/root/.profile.d/00-domain-gid-clear'
GUIDE = ROOT / 'overlay/root/.profile.d/zz-domain-gid-guidance'
MARKER = Path('/run/turnkey-domain-gid-unmapped')


class LoginGuidance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(lambda: MARKER.unlink(missing_ok=True))
        MARKER.unlink(missing_ok=True)
        stub = Path(self.temp.name) / 'systemctl'
        stub.write_text('#!/bin/sh\ncase "$1" in\n'
                        'is-enabled) [ "$FENCE" = yes ];;\n'
                        'is-failed) [ "$FAILED" = yes ];;\n'
                        '*) exit 2;;\nesac\n')
        stub.chmod(0o755)

    def login(self, fence='yes', failed='yes', recreate='no', interactive=True):
        env = dict(os.environ, PATH=self.temp.name + ':' + os.environ['PATH'],
                   FENCE=fence, FAILED=failed, RECREATE=recreate)
        inner = (f'. {shlex.quote(str(CLEAR))}; '
                 f'[ "$RECREATE" != yes ] || : > {MARKER}; '
                 f'. {shlex.quote(str(GUIDE))}')
        if interactive:
            command = 'bash --noprofile --norc -ic ' + shlex.quote(inner)
            args = ['script', '-q', '-e', '-c', command, '/dev/null']
        else:
            args = ['bash', '--noprofile', '--norc', '-c', inner]
        return subprocess.run(args, input='', text=True, env=env,
                              capture_output=True, check=True).stdout

    def test_known_failure_shows_fixed_guidance(self):
        output = self.login(recreate='yes')
        self.assertIn('privileged container or a virtual machine', output)
        self.assertIn('compatible ACL support', output)

    def test_stale_marker_and_unrelated_failure_are_silent(self):
        MARKER.touch()
        self.assertNotIn('Samba cannot', self.login())
        self.assertFalse(MARKER.exists())

    def test_success_disabled_fence_and_noninteractive_are_silent(self):
        self.assertNotIn('Samba cannot', self.login(failed='no', recreate='yes'))
        self.assertNotIn('Samba cannot', self.login(fence='no', recreate='yes'))
        self.assertNotIn('Samba cannot', self.login(recreate='yes', interactive=False))


if __name__ == '__main__':
    unittest.main()
