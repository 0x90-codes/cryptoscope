"""Exact minimax collection with wildcard metadata and bounded read failures."""
from functools import lru_cache
from .planner import plan
from .contracts import require


def adaptive(catalog, failures=0, budget=30000):
    require(type(failures) is int and failures in (0, 1), 'failures')
    require(type(catalog) is dict, 'catalog')
    costs, rows = catalog.get('costs'), catalog.get('builds')
    viable = tuple(plan(catalog, budget=0)['viable'])
    fields = tuple(sorted(costs.keys() - catalog['observed'].keys()))
    require(len(fields) <= 12 and len(viable) <= 24, 'adaptive dimensions')
    decisions = {}
    states = 0

    @lru_cache(None)
    def solve(candidates, remaining, losses):
        nonlocal states
        states += 1
        if states > budget:
            raise ValueError('Adaptive state budget exceeded. No optimality claim.')
        if len(candidates) <= 1:
            return 0
        # A pair must survive deletion of any allowed set of measurements.
        for i, a in enumerate(candidates):
            for b in candidates[:i]:
                if sum(f in rows[a] and f in rows[b] and rows[a][f] != rows[b][f]
                       for f in remaining) <= losses:
                    return None
        best = None
        for field in remaining:
            values = sorted({rows[a][field] for a in candidates if field in rows[a]})
            if len(values) < 2:
                continue
            rest = tuple(f for f in remaining if f != field)
            branches = [('value', v, (tuple(a for a in candidates if rows[a].get(field, v) == v),
                                      rest, losses)) for v in values]
            unknown = tuple(a for a in candidates if field not in rows[a])
            if unknown:
                branches.append(('other', None, (unknown, rest, losses)))
            if losses:
                branches.append(('failure', None, (candidates, rest, losses-1)))
            worst = 0
            for _, _, child in branches:
                result = solve(*child)
                if result is None:
                    break
                worst = max(worst, result)
                if best is not None and costs[field] + worst >= best:
                    break
            else:
                best = costs[field] + worst
                decisions[candidates, remaining, losses] = field, branches
        return best

    root = viable, fields, failures
    nodes = []
    ids = {}

    def emit(state):
        if state in ids:
            return ids[state]
        index = ids[state] = len(nodes)
        node = dict(candidates=list(state[0]), worst_cost=solve(*state))
        nodes.append(node)
        if state in decisions:
            field, branches = decisions[state]
            node.update(field=field, edges=[dict(kind=k, value=v, to=emit(child))
                                          for k, v, child in branches])
        return index

    try:
        cost = solve(*root) if viable else None
        if cost is not None:
            emit(root)
        return dict(status='inconsistent' if not viable else 'impossible' if cost is None else 'optimal',
                    failures=failures, worst_cost=cost, states=states, nodes=nodes)
    finally:
        solve.cache_clear()
