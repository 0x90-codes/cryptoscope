"""Independent enumeration of every observation subset for small cases."""
from itertools import combinations
from random import Random
from statistics import median
import json

from cryptoscope.planner import plan


def oracle(catalog):
    rows = list(catalog['builds'].values())
    keys = list(catalog['costs'])
    constraints = []
    for left, right in combinations(rows, 2):
        delta = {k for k in left.keys() & right.keys() if left[k] != right[k]}
        if delta:
            constraints.append(delta)
    return min(sum(catalog['costs'][k] for k in subset)
               for n in range(len(keys)+1) for subset in combinations(keys,n)
               if all(delta.intersection(subset) for delta in constraints))


def cases(seed=20261226, count=250):
    rng = Random(seed)
    for missing in (0, .25, .5):
        for _ in range(count):
            costs = {str(i): rng.randint(1,10) for i in range(8)}
            rows = {str(i): {k: str(rng.randrange(3)) for k in costs if rng.random() >= missing}
                    for i in range(8)}
            yield missing, dict(builds=rows, costs=costs, observed={})


def study():
    groups = {}
    for missing, case in cases():
        result = plan(case)
        optimum = oracle(case)
        if result['cost'] != optimum or not result['minimum_proven']:
            raise AssertionError(case)
        groups.setdefault(missing, []).append(result)
    return [dict(missing=k, cases=len(v), exact_agreement=len(v),
                 greedy_more_expensive=sum(r['greedy_cost'] > r['cost'] for r in v),
                 partial=sum(bool(r['unresolved']) for r in v),
                 total_optimal_cost=sum(r['cost'] for r in v),
                 total_greedy_cost=sum(r['greedy_cost'] for r in v),
                 median_states=median(r['states'] for r in v)) for k,v in groups.items()]


if __name__ == '__main__':
    print(json.dumps(study(), indent=2))
