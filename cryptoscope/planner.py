"""Minimum-cost nonadaptive evidence selection over a finite build catalog."""
from itertools import combinations
from functools import lru_cache
from .contracts import require, bounded
from .policy import unique
import json


def load_catalog(path):
    return json.loads(bounded(path, 1024**2), object_pairs_hook=unique)


def plan(catalog, budget=50000):
    require(type(catalog) is dict and set(catalog) == {'costs','builds','observed'}, 'catalog')
    costs, builds, observed = (catalog[k] for k in ('costs','builds','observed'))
    require(all(type(x) is dict for x in (costs, builds, observed)), 'maps')
    require(1 <= len(costs) <= 32 and 1 <= len(builds) <= 32, 'dimensions')
    require(all(type(k) is str and 0 < len(k) <= 128 for k in [*costs,*builds]), 'labels')
    require(all(type(v) is int and 0 < v <= 10**9 for v in costs.values()), 'costs')
    for row in [observed, *builds.values()]:
        require(type(row) is dict and row.keys() <= costs.keys() and
                all(type(v) is str and 0 < len(v) <= 256 for v in row.values()), 'values')
    viable = sorted(k for k, row in builds.items()
                    if all(row.get(f, v) == v for f, v in observed.items()))
    fields = sorted(costs.keys() - observed.keys())
    masks = [0] * len(fields)
    pairs, unresolved = [], []
    for a, b in combinations(viable, 2):
        differing = [i for i, f in enumerate(fields) if f in builds[a] and f in builds[b]
                     and builds[a][f] != builds[b][f]]
        if not differing:
            unresolved.append([a,b])
            continue
        for i in differing:
            masks[i] |= 1 << len(pairs)
        pairs.append((a,b))
    full = (1 << len(pairs)) - 1
    options = [[i for i, m in enumerate(masks) if m & (1 << p)] for p in range(len(pairs))]
    order = sorted(range(len(pairs)), key=lambda p: len(options[p]))
    weights = [costs[f] for f in fields]

    def greedy():
        remaining, chosen = full, []
        while remaining:
            i = max(range(len(fields)), key=lambda j: (remaining & masks[j]).bit_count()/weights[j])
            chosen.append(i)
            remaining &= ~masks[i]
        return sum(weights[i] for i in chosen), tuple(sorted(chosen))

    calls = 0

    @lru_cache(maxsize=None)
    def solve(remaining):
        nonlocal calls
        calls += 1
        if calls > budget:
            raise OverflowError
        if not remaining:
            return 0, ()
        pivot = next(p for p in order if remaining & (1 << p))
        best = None
        for i in options[pivot]:
            cost, chosen = solve(remaining & ~masks[i])
            candidate = cost + weights[i], tuple(sorted((*chosen, i)))
            if best is None or candidate < best:
                best = candidate
        return best

    baseline, fallback = greedy()
    try:
        (cost, chosen), exact = solve(full), True
    except OverflowError:
        cost, chosen, exact = baseline, fallback, False
    finally:
        solve.cache_clear()
    return dict(status='inconsistent' if not viable else 'unique' if len(viable)==1 else
                'partial' if unresolved else 'separable', viable=viable,
                unresolved=unresolved, minimum_proven=exact, states=calls,
                cost=cost, greedy_cost=baseline, selected=[fields[i] for i in chosen],
                witnesses=[dict(pair=pair, field=next(fields[i] for i in chosen if masks[i] & (1 << p)))
                           for p, pair in enumerate(pairs)])
