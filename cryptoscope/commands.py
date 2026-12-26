"""Additional CLI commands. All produce JSON on standard output."""
import json
from pathlib import Path
from .artifacts import compare, graph, sbom, verify
from .planner import load_catalog
from .variants import select
from .contracts import require


def variants(paths, losses):
    rows = []
    from .planner import plan
    for i, path in enumerate(paths):
        catalog = load_catalog(path)
        plan(catalog, budget=0)
        require(not catalog['observed'], 'variant catalogs must be unfiltered')
        rows.extend((tag,str(i),row) for tag,row in catalog['builds'].items())
    return select(rows, losses)


def register(commands):
    cmp = commands.add_parser('compare', help='Compare file digests and ELF inventories')
    cmp.add_argument('left', type=Path)
    cmp.add_argument('right', type=Path)
    cmp.set_defaults(run=lambda a: compare(a.left,a.right))
    bom = commands.add_parser('sbom', help='Export a direct dependency inventory')
    bom.add_argument('target', type=Path)
    bom.add_argument('--format', choices=('cyclonedx','spdx'), default='cyclonedx')
    bom.set_defaults(run=lambda a: sbom(a.target,a.format))
    deps = commands.add_parser('graph', help='Propagate changes by literal dependency names')
    deps.add_argument('paths', nargs='+', type=Path)
    deps.add_argument('--changed', action='append', default=[])
    deps.set_defaults(run=lambda a: graph(a.paths,a.changed))
    provenance = commands.add_parser('provenance', help='Verify a signed build manifest')
    for field in ('target','manifest','signature','allowed_signers'):
        provenance.add_argument(field, type=Path)
    provenance.add_argument('--identity', required=True)
    provenance.set_defaults(run=lambda a: verify(a.target,a.manifest,a.signature,
                                                a.allowed_signers,a.identity))
    robust = commands.add_parser('variants', help='Select fields across allowed build profiles')
    robust.add_argument('paths', nargs='+', type=Path)
    robust.add_argument('--failures', type=int, choices=(0,1), default=0)
    robust.set_defaults(run=lambda a: variants(a.paths,a.failures))
