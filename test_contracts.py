import itertools
import json
import struct
import tempfile
import unittest
from pathlib import Path

from cryptoscope.contracts import load_reports, validate
from cryptoscope.inventory import identify
from cryptoscope.policy import evaluate
from test_cryptoscope import header


def fixture(machine, wide, endian):
    """Minimal linked string and dynamic sections, independent of host ABI."""
    blob = bytearray(header(machine, wide, endian))
    stride, width = (64, 16) if wide else (40, 8)
    offset = len(blob)
    struct.pack_into(endian + ('Q' if wide else 'I'), blob, 40 if wide else 32, offset)
    struct.pack_into(endian + 'HH', blob, 58 if wide else 46, stride, 3)
    blob.extend(bytes(stride))
    strings = b'\0libfixture.so\0'
    base = offset + stride * 3
    fmt = endian + ('IIQQQQIIQQ' if wide else '10I')
    blob.extend(struct.pack(fmt, 0, 3, 0, 0, base, len(strings), 0, 0, 1, 0))
    blob.extend(struct.pack(fmt, 0, 6, 0, 0, base + len(strings), width*2, 1, 0, 1, width))
    return bytes(blob) + strings + struct.pack(endian + ('4Q' if wide else '4I'), 1, 1, 0, 0)


class Contracts(unittest.TestCase):
    def test_dynamic_sections(self):
        for arch, wide in [(40, False), (183, True), (62, True)]:
            for order in '<>':
                data = fixture(arch, wide, order)
                self.assertEqual(identify(data)[2], ['libfixture.so'])
                for end in range(4, len(data)):
                    with self.assertRaises(ValueError):
                        identify(data[:end])

    def test_policy_truth_table(self):
        keys = ('peer_verification', 'hostname_verification', 'minimum_tls')
        for values in itertools.product([None, True, False], [None, True, False], [None, '1.2', '1.3']):
            profile = {k: v for k, v in zip(keys, values) if v is not None}
            profile['sha256'] = 'a'*64
            result = evaluate(json.dumps(profile).encode(), profile['sha256'])
            expected = ['unknown' if v is None else 'match' if v in (True, '1.3')
                        else 'deviation' for v in values]
            self.assertEqual([row['state'] for row in result['checks']], expected)

    def test_reject_forged_results(self):
        r = dict(schema=1, target='a', sha256='a'*64, size=8, format='opaque',
                 architecture=None, needed=None, **evaluate(None, 'a'*64))
        validate(r)
        for key, value in [('schema', True), ('size', False), ('needed', []),
                           ('baseline', 'x'), ('architecture', 'ARM32'), ('extra', 1)]:
            with self.assertRaises(ValueError):
                validate({**r, key: value})
        for key in ('state', 'severity', 'guidance', 'expected', 'declared'):
            with self.assertRaises(ValueError):
                validate({**r, 'checks': [{**r['checks'][0], key: 'fake'}, *r['checks'][1:]]})

    def test_report_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/'bad.json'
            for raw in (b'{"x":1,"x":2}', b' ' * (4*1024**2+1)):
                p.write_bytes(raw)
                with self.assertRaises(ValueError):
                    load_reports([p])
