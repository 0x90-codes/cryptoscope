"""Compare explicit build declarations against a versioned project baseline."""
import json
import hashlib

RULES = {
    'peer_verification': (True, 'high', 'Require certificate validation in the build profile.'),
    'hostname_verification': (True, 'high', 'Require service identity checks in the client profile.'),
    'minimum_tls': ('1.3', 'medium', 'Review compatibility with the project TLS 1.3 baseline.'),
}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate declaration')
    return obj


def evaluate(raw, digest):
    profile = json.loads(raw, object_pairs_hook=unique) if raw is not None else {}
    if type(profile) is not dict or profile.keys() - (RULES.keys() | {'sha256'}):
        raise ValueError('Unknown profile field or invalid object')
    if raw is not None and profile.get('sha256') != digest:
        raise ValueError('Profile must identify this exact artifact by sha256')
    rows = []
    for field, (expected, severity, guidance) in RULES.items():
        actual = profile.get(field)
        if field in profile and (type(actual) is not type(expected) or
                                 (field == 'minimum_tls' and actual not in ('1.2', '1.3'))):
            raise ValueError('Invalid declaration for ' + field)
        state = 'unknown' if actual is None else 'match' if actual == expected else 'deviation'
        rows.append(dict(field=field, expected=expected, declared=actual, state=state,
                         severity=severity if state == 'deviation' else 'none', guidance=guidance))
    return dict(baseline='tls-client/1', profile_sha256=hashlib.sha256(raw).hexdigest()
                if raw is not None else None, checks=rows)
