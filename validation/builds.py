"""Build a 16-release, multi-component corpus from four independent switches."""
import hashlib
import itertools
import json
import subprocess
import tempfile
from pathlib import Path
from cryptoscope.planner import plan

# Synthetic release components consume overlapping configuration flags.
COMPONENTS = {'client': (0,1), 'worker': (1,2), 'codec': (2,3),
              'agent': (0,3), 'index': (0,), 'store': (2,)}
COSTS = dict(client=5, worker=4, codec=5, agent=4, index=1, store=1)


def generate():
    catalog = dict(costs=COSTS, builds={}, observed={})
    with tempfile.TemporaryDirectory() as folder:
        for bits in itertools.product((0,1), repeat=4):
            row = {}
            for name, indices in COMPONENTS.items():
                source = 'const unsigned char settings[] = {' + ','.join(str(bits[i]) for i in indices) + '};'
                subprocess.run(['gcc','-x','c','-c','-o','component.o','-'], cwd=folder,
                               input=source.encode(), timeout=10, check=True)
                row[name] = hashlib.sha256((Path(folder)/'component.o').read_bytes()).hexdigest()
            catalog['builds']['release-'+''.join(map(str,bits))] = row
    return catalog


if __name__ == '__main__':
    catalog = generate()
    print(json.dumps(catalog, indent=2))
