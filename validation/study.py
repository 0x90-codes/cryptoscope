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
    static_files = []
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
        # Only the independent oracle determines eligibility. Missing inventory
        # on a dynamic file must still fail the agreement check.
        if output.strip() == 'There is no dynamic section in this file.':
            if record['needed'] is not None:
                raise RuntimeError(f'Unexpected dynamic metadata for {path}')
            static_files.append(path.name)
            continue
        if 'Dynamic section at offset' not in output:
            raise RuntimeError(f'Unrecognized readelf output for {path}')
        samples = []
        for _ in range(7):
            start = time.perf_counter_ns()
            inventory(path)
            samples.append(time.perf_counter_ns() - start)
        rows.append(dict(name=path.name, sha256=record['sha256'], size=record['size'],
                         observed=record['needed'], reference=reference, times_ns=samples))
        if len(rows) == 100:
            break
    if len(rows) != 100:
        raise RuntimeError(f'Expected 100 unique dynamic ELF files, got {len(rows)}')
    times = sorted(statistics.median(r['times_ns']) for r in rows)
    summary = dict(samples=len(rows), available=sum(r['observed'] is not None for r in rows),
                   agreement=sum(r['observed'] == r['reference'] for r in rows),
                   median_us=statistics.median(times)/1000,
                   p95_us=times[(95*len(times)-1)//100]/1000,
                   python=platform.python_version(), machine=platform.machine(),
                   readelf=subprocess.check_output(['readelf','--version'], text=True).splitlines()[0])
    return dict(summary=summary, rows=rows, excluded_no_dynamic_section=static_files)


if __name__ == '__main__':
    print(json.dumps(study(), indent=2))
