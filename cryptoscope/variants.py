"""Minimize component reads across a finite set of allowed build variants."""
from itertools import combinations
from .contracts import require


def select(rows, failures=0):
    """Rows are (release, profile, component digest map). Missing values are wildcards."""
    require(1 <= len(rows) <= 128 and failures in (0, 1), 'variant count or failures')
    fields = sorted(set().union(*(r[2] for r in rows)))
    require(len(fields) <= 16, 'component count')
    constraints = set()
    conflicts = []
    for (a, x, left), (b, y, right) in combinations(rows, 2):
        if a == b:
            continue
        delta = frozenset(k for k in left.keys() & right.keys() if left[k] != right[k])
        if len(delta) <= failures:
            conflicts.append([[a,x],[b,y]])
        constraints.add(delta)
    if conflicts:
        return dict(selected=None, conflicts=conflicts)
    # Supersets impose no extra requirements for a uniform failure budget.
    minimal = []
    for delta in sorted(constraints, key=len):
        if not any(e < delta for e in minimal):
            minimal.append(delta)
    for size in range(len(fields)+1):
        for subset in combinations(fields, size):
            if all(len(d.intersection(subset)) > failures for d in minimal):
                return dict(selected=list(subset), conflicts=[])
    raise AssertionError('Full set must satisfy every feasible constraint')


def identify_release(rows, observed):
    return sorted({tag for tag, _, values in rows
                   if all(values.get(k, v) == v for k, v in observed.items())})


def compare_profiles(results):
    rows = [(tag, profile, fields) for profile, result in results.items()
            for tag, fields in result['catalog']['builds'].items()]
    report = {}
    for loss in (0,1):
        decision = select(rows, loss)
        chosen = decision['selected']
        if chosen is not None:
            trials = 0
            for tag, _, values in rows:
                for drop in [None] + (chosen if loss else []):
                    observed = {k:values[k] for k in chosen if k != drop and k in values}
                    if identify_release(rows, observed) != [tag]:
                        raise AssertionError('Incorrect variant identification')
                    trials += 1
            decision['replayed'] = trials
        report[str(loss)] = decision
    return report
