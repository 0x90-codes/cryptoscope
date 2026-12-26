"""Compile pinned upstream programs without executing them."""
import argparse
import hashlib
import json
import platform
import subprocess
import tempfile
from pathlib import Path
from urllib.request import urlopen

from cryptoscope.inventory import inventory
from cryptoscope.planner import plan
from cryptoscope.adaptive import adaptive
from cryptoscope.variants import compare_profiles

LOCK = Path(__file__).with_name('sources.json')
PROFILES = {'debug': ['-O0'], 'release': ['-O2'], 'small': ['-Os'], 'stripped': ['-O2','-s']}


def sources(root, download=False):
    for rel, entry in json.loads(LOCK.read_text()).items():
        path = root / rel
        if download and not path.exists():
            with urlopen(entry['url'], timeout=20) as stream:
                data = stream.read(1024**2).rstrip() + b'\n'
            if hashlib.sha256(data).hexdigest() != entry['sha256']:
                raise ValueError('Source mismatch: ' + rel)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
            raise ValueError('Source mismatch: ' + rel)
        yield path


def build(source, flags, cc):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / source.name).write_bytes(source.read_bytes())
        subprocess.run([cc, *flags, '-include', 'unistd.h', source.name, '-lz', '-o', 'app'],
                       cwd=root, timeout=30, check=True)
        return inventory(root / 'app')


def evaluate(records):
    results = {}
    for profile, builds in records.items():
        catalog = dict(costs={f:1 for f in next(iter(builds.values()))}, observed={},
                       builds={tag:{f:r['sha256'] for f,r in row.items()} for tag,row in builds.items()})
        fixed = plan(catalog)
        transfer = {}
        for other, samples in records.items():
            counts = dict(correct=0, ambiguous=0, rejected=0, wrong=0)
            for tag, row in samples.items():
                obs = {f:row[f]['sha256'] for f in fixed['selected']}
                candidates = plan({**catalog,'observed':obs})['viable']
                state = ('rejected' if not candidates else 'wrong' if tag not in candidates else
                         'correct' if len(candidates)==1 else 'ambiguous')
                counts[state] += 1
            transfer[other] = counts
        results[profile] = dict(catalog=catalog, fields=fixed['selected'], unresolved=fixed['unresolved'],
                                loss_costs=[adaptive(catalog,n)['worst_cost'] for n in (0,1)],
                                transfer=transfer)
    return results


def held_out(results):
    from cryptoscope.variants import identify_release, select
    scores = {}
    for unseen, test in results.items():
        training = [(tag,profile,values) for profile, data in results.items() if profile != unseen
                    for tag,values in data['catalog']['builds'].items()]
        fields = select(training)['selected']
        if fields is None:
            scores[unseen] = None
            continue
        scores[unseen] = {tag:identify_release(training, {k:row[k] for k in fields})
                          for tag,row in test['catalog']['builds'].items()}
    return scores


def experiment(root, cc):
    paths = list(sources(root))
    records = {}
    repeats = []
    for profile, flags in PROFILES.items():
        records[profile] = {}
        for path in paths:
            first, second = (build(path, flags, cc) for _ in range(2))
            tag = path.parent.name
            records[profile].setdefault(tag,{})[path.stem] = first
            repeats.append(dict(profile=profile, tag=tag, component=path.stem,
                                digest=second['sha256'], identical=first==second))
    version = subprocess.check_output([cc,'--version'], text=True).splitlines()[0]
    results = evaluate(records)
    return dict(compiler=version, machine=platform.machine(), flags=PROFILES,
                records=records, repeats=repeats, results=results,
                variants=compare_profiles(results), held_out=held_out(results))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--download', action='store_true')
    parser.add_argument('--cc', choices=['gcc','clang'], default='gcc')
    args = parser.parse_args()
    if args.download:
        list(sources(args.directory, True))
    print(json.dumps(experiment(args.directory,args.cc), indent=2, sort_keys=True))
