"""Independent fixed-subset enumeration and exhaustive policy replay."""
from itertools import combinations
import json
from random import Random
from cryptoscope.adaptive import adaptive


def fixed(case, losses):
    rows = case['builds'].values()
    costs = case['costs']
    differences = [{k for k in a.keys() & b.keys() if a[k] != b[k]}
                   for a, b in combinations(rows, 2)]
    return min((sum(costs[f] for f in subset)
                for n in range(len(costs)+1) for subset in combinations(costs, n)
                if all(len(d.intersection(subset)) > losses for d in differences)), default=None)


def replay(case, result):
    nodes = result['nodes']

    def walk(index, build, losses, seen):
        node = nodes[index]
        if 'field' not in node:
            if node['candidates'] != [build]:
                raise AssertionError('Wrong identity')
            return 0
        f = node['field']
        if f in seen:
            raise AssertionError('Repeated measurement')
        row = case['builds'][build]
        possible = [('value', row[f])] if f in row else [
            ('value', v) for v in {case['builds'][a][f] for a in node['candidates']
                                  if f in case['builds'][a]}] + [('other', None)]
        if losses:
            possible.append(('failure', None))
        edges = {(e['kind'],e['value']): e['to'] for e in node['edges']}
        return case['costs'][f] + max(walk(edges[k,v], build, losses-int(k=='failure'), seen | {f})
                                      for k,v in possible)

    return max(walk(0, a, result['failures'], set()) for a in case['builds'])


def study():
    rng = Random(71219)
    for missing in (0, .15):
        samples = []
        for _ in range(100):
            costs = {str(i): rng.randint(1,9) for i in range(6)}
            rows = {str(i): {f: str(rng.randrange(3)) for f in costs if rng.random() >= missing}
                    for i in range(6)}
            samples.append(dict(builds=rows, costs=costs, observed={}))
        for losses in (0,1):
            comparisons = []
            for case in samples:
                base = fixed(case, losses)
                result = adaptive(case, losses)
                cost = result['worst_cost']
                if base is None and cost is None:
                    continue
                if base is None or cost is None or cost > base or replay(case, result) != cost:
                    raise AssertionError(case)
                comparisons.append((base,cost))
            yield dict(missing=missing, failures=losses, total=len(samples), feasible=len(comparisons),
                       improved=sum(a>b for a,b in comparisons), fixed=sum(a for a,b in comparisons),
                       adaptive=sum(b for a,b in comparisons))


if __name__ == '__main__':
    print(json.dumps(list(study()), indent=2))
