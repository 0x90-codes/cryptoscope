"""Paired differential study against GNU readelf. Run as python -m validation.study."""
import json
import platform
import re
import statistics
import subprocess
import time
from pathlib import Path

from cryptoscope.inventory import inventory


def study():
    rows = []
    seen = set()
    for path in sorted(Path('/usr/bin').iterdir()):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024**2:
            continue
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
        record = inventory(path)
        if record['sha256'] in seen:
            continue
        seen.add(record['sha256'])
        output = subprocess.check_output(['readelf', '-dW', path], env={'LC_ALL': 'C'},
                                         timeout=5, text=True)
        reference = sorted(set(re.findall(r'\(NEEDED\).*?\[(.*?)\]', output)))
        samples = []
        for _ in range(7):
            start = time.perf_counter_ns()
            inventory(path)
            samples.append(time.perf_counter_ns() - start)
        rows.append(dict(name=path.name, sha256=record['sha256'], size=record['size'],
                         observed=record['needed'], reference=reference, times_ns=samples))
        if len(rows) == 100:
            break
    if not rows:
        raise RuntimeError('Empty study corpus')
    times = sorted(statistics.median(r['times_ns']) for r in rows)
    summary = dict(samples=len(rows), available=sum(r['observed'] is not None for r in rows),
                   agreement=sum(r['observed'] == r['reference'] for r in rows),
                   median_us=statistics.median(times)/1000,
                   p95_us=times[(95*len(times)-1)//100]/1000,
                   python=platform.python_version(), machine=platform.machine(),
                   readelf=subprocess.check_output(['readelf','--version'], text=True).splitlines()[0])
    return dict(summary=summary, rows=rows)


if __name__ == '__main__':
    print(json.dumps(study(), indent=2))
