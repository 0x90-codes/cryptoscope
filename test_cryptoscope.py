import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptoscope.inventory import identify, inventory
from cryptoscope.policy import evaluate
from cryptoscope.__main__ import render


def header(machine, wide, order='<'):
    ident = b'\x7fELF' + bytes([1 + wide, 1 if order == '<' else 2, 1]) + bytes(9)
    return ident + struct.pack(order + 'HHI' + ('QQQ' if wide else 'III') + 'I6H',
                               2, machine, 1, 0, 0, 0, 0, 64 if wide else 52, 0, 0, 0, 0, 0)


class Tests(unittest.TestCase):
    def test_architectures(self):
        for machine, wide, name in [(62, True, 'x86-64'), (40, False, 'ARM32'), (183, True, 'AArch64')]:
            for order in '<>':
                self.assertEqual(identify(header(machine, wide, order)), ('ELF', name, None))

    def test_truncation(self):
        data = header(62, True)
        for i in range(4, len(data)):
            with self.assertRaises(ValueError):
                identify(data[:i])

    def test_table_overflow(self):
        data = bytearray(header(62, True))
        struct.pack_into('<Q', data, 40, 2**64-1)
        struct.pack_into('<HH', data, 58, 64, 1)
        with self.assertRaises(ValueError):
            identify(data)

    def test_host_dependencies(self):
        import re
        path = '/bin/ls'
        output = subprocess.check_output(['readelf', '-d', path], env={'LC_ALL': 'C'}, text=True)
        self.assertEqual(inventory(path)['needed'], sorted(re.findall(r'\(NEEDED\).*?\[(.*?)\]', output)))

    def test_containers(self):
        for magic, fmt in [(b'UBI#', 'UBI signature'), (b'hsqs', 'SquashFS signature'), (b'x', 'opaque')]:
            self.assertEqual(identify(magic), (fmt, None, None))

    def test_no_evidence(self):
        self.assertTrue(all(c['state'] == 'unknown' for c in evaluate(None, 'x')['checks']))

    def test_invalid_profiles(self):
        for raw in [b'{}', b'{"sha256":"x","sha256":"x"}', b'{"sha256":"x","peer_verification":1}',
                    b'{"sha256":"x","extra":1}', b'{"sha256":"y"}']:
            with self.assertRaises(ValueError):
                evaluate(raw, 'x')

    def test_html_boundary(self):
        self.assertNotIn(b'</script><img', render([{'target': '</script><img'}]))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            target = path / 'sample'
            target.write_bytes(header(40, False))
            profile = path / 'build.json'
            cmd = [sys.executable, '-m', 'cryptoscope', 'scan', str(target), '--strict',
                   '--out', folder, '--profile', str(profile)]
            settings = dict(sha256=inventory(target)['sha256'], minimum_tls='1.3',
                            hostname_verification=True, peer_verification=True)
            for value, code in [(True, 0), (False, 1), (1, 2)]:
                settings['peer_verification'] = value
                profile.write_text(json.dumps(settings))
                self.assertEqual(subprocess.run(cmd, capture_output=True, timeout=5).returncode, code)
            self.assertEqual(json.loads((path/'findings.json').read_text())['checks'][0]['state'], 'deviation')
            self.assertEqual(target.read_bytes(), header(40, False))
