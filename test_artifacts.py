import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from random import Random
from unittest.mock import patch

from cryptoscope.artifacts import compare, graph, sbom, verify
from cryptoscope.variants import select, compare_profiles
from validation.releases import evaluate, held_out


class ArtifactTests(unittest.TestCase):
    def test_signed_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key, allowed, manifest, target = [root/name for name in ('key','allowed','build','app')]
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)], check=True)
            allowed.write_text('ci ' + (root/'key.pub').read_text())
            target.write_bytes(b'release')
            manifest.write_text(json.dumps(dict(sha256=hashlib.sha256(b'release').hexdigest(),
                                                source='test', builder='local')))
            subprocess.run(['ssh-keygen','-Y','sign','-q','-n','cryptoscope-build-v1',
                            '-f',str(key),str(manifest)], check=True)
            args = (target,manifest,root/'build.sig',allowed)
            self.assertTrue(verify(*args,'ci')['verified'])
            with self.assertRaises(ValueError):
                verify(*args,'unknown')
            target.write_bytes(b'other')
            with self.assertRaises(ValueError):
                verify(*args,'ci')
            target.write_bytes(b'release')
            manifest.write_text(manifest.read_text()+' ')
            with self.assertRaises(ValueError):
                verify(*args,'ci')

    def test_formats(self):
        cdx = sbom('/bin/ls','cyclonedx')
        spdx = sbom('/bin/ls','spdx')
        self.assertEqual([c['name'] for c in cdx['components']],
                         [p['name'] for p in spdx['packages'][1:]])
        self.assertEqual(len(spdx['packages']),len(spdx['relationships']))
        self.assertTrue(compare('/bin/ls','/bin/ls')['identical'])
        self.assertFalse(compare('/bin/ls','/bin/cat')['identical'])

    def test_graph_cycle(self):
        deps = {'a':['b'], 'b':['a','c'], 'c':None}
        with patch('cryptoscope.artifacts.inventory',lambda p:dict(target=p,needed=deps[p])):
            result = graph(deps,['c'])
        self.assertEqual(result['possibly_affected'],['a','b','c'])
        self.assertEqual(result['unknown'],['c'])

    def test_replay(self):
        data = json.loads(Path('validation/releases.json').read_text())
        self.assertEqual(evaluate(data['records']),data['results'])
        self.assertEqual(held_out(data["results"]),data["held_out"])
        self.assertEqual(compare_profiles(data['results']),data['variants'])
        self.assertEqual(data['variants']['0']['replayed'],16)
        self.assertEqual(len(data['variants']['1']['conflicts']),4)

    def test_variant_properties(self):
        rng = Random(717)
        for _ in range(120):
            rows = [(i//2,i,{str(f):str(rng.randrange(4)) for f in range(5)
                             if rng.random() < .85}) for i in range(6)]
            for loss in (0,1):
                answer = select(rows,loss)['selected']
                possible = []
                for mask in range(32):
                    fields = [str(f) for f in range(5) if mask & (1<<f)]
                    if all(sum(k in l and k in r and l[k]!=r[k] for k in fields)>loss
                           for a,_,l in rows for b,_,r in rows if a<b):
                        possible.append(len(fields))
                self.assertEqual(None if answer is None else len(answer), min(possible,default=None))
