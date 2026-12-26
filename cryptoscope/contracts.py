"""Schema 1 trust boundary. Recompute policy outcomes before displaying reports."""
import json
import re

from .policy import RULES, evaluate, unique

FIELDS = set('target sha256 size format architecture needed schema baseline profile_sha256 checks'.split())


def bounded(path, limit):
    if not path.is_file():
        raise ValueError('Expected a regular file')
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f'{path.name} exceeds {limit} bytes')
    return raw


def require(valid, field):
    if not valid:
        raise ValueError('Invalid report field: ' + field)


def validate(r):
    require(type(r) is dict and r.keys() == FIELDS, 'keys')
    require(type(r['schema']) is int and r['schema'] == 1, 'schema')
    require(isinstance(r['target'], str) and 0 < len(r['target']) <= 512, 'target')
    require(type(r['size']) is int and 0 < r['size'] <= 128 * 1024**2, 'size')
    for key in ('sha256', 'profile_sha256'):
        if key == 'profile_sha256' and r[key] is None:
            continue
        require(isinstance(r[key], str) and re.fullmatch('[a-f0-9]{64}', r[key]), key)
    require(r['format'] in ('ELF', 'opaque', 'UBI signature', 'SquashFS signature'), 'format')
    require(r['architecture'] in (None, 'ARM32', 'AArch64', 'x86-64'), 'architecture')
    names = r['needed']
    if r['format'] != 'ELF':
        require(names is None and r['architecture'] is None, 'format consistency')
    if names is not None:
        require(type(names) is list and len(names) <= 1024 and
                all(type(n) is str and 0 < len(n) <= 2044 and n.isascii() for n in names)
                and names == sorted(set(names)), 'needed')
    rows = r['checks']
    require(type(rows) is list and len(rows) == len(RULES), 'checks')
    profile = {'sha256': r['sha256']}
    for key, row in zip(RULES, rows):
        require(type(row) is dict and row.get('field') == key, 'check order')
        if row.get('declared') is not None:
            profile[key] = row['declared']
    require(len(profile) == 1 or r['profile_sha256'] is not None, 'profile provenance')
    expected = evaluate(json.dumps(profile).encode(), r['sha256'])
    require(r['baseline'] == expected['baseline'], 'baseline')
    require(json.dumps(rows, sort_keys=True) == json.dumps(expected['checks'], sort_keys=True),
            'inconsistent policy outcome')
    return r


def load_reports(paths):
    require(0 < len(paths) <= 64, 'report count')
    remaining = 16 * 1024**2
    records = []
    for path in sorted(paths, key=lambda p: p.stat().st_mtime_ns, reverse=True):
        raw = bounded(path, min(remaining, 4 * 1024**2))
        remaining -= len(raw)
        records.append(validate(json.loads(raw, object_pairs_hook=unique)))
    return records
