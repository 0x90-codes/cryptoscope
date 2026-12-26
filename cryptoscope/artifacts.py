"""Artifact comparison, dependency observations and signed manifest verification."""
import hashlib
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .contracts import bounded, require
from .inventory import inventory
from .policy import unique


def compare(left, right):
    before, after = inventory(left), inventory(right)
    known = before['needed'] is not None and after['needed'] is not None
    changed = {k:[before[k],after[k]] for k in ('architecture','format','size','sha256')
               if before[k] != after[k]}
    return dict(identical=before['sha256']==after['sha256'], changes=changed,
                added=sorted(set(after['needed']) - set(before['needed'])) if known else None,
                removed=sorted(set(before['needed']) - set(after['needed'])) if known else None)


def graph(paths, changed):
    records = [inventory(p) for p in paths]
    names = {r['target'] for r in records}
    require(len(names)==len(records), 'duplicate basenames')
    edges = {r['target']:r['needed'] for r in records}
    affected = set(changed)
    while True:
        parents = {k for k, deps in edges.items() if affected.intersection(deps or [])}
        if parents <= affected:
            break
        affected.update(parents)
    return dict(edges=edges, possibly_affected=sorted(affected & names),
                unknown=sorted(k for k,v in edges.items() if v is None))


def sbom(path, fmt):
    record = inventory(path)
    target, digest, deps = record['target'], record['sha256'], record['needed']
    require(deps is not None, 'direct dependency metadata unavailable')
    note = 'Direct ELF names only. Versions and transitive dependencies unresolved.'
    if fmt == 'cyclonedx':
        root = {'type':'file','name':target,'bom-ref':'root','description':note,
                'hashes':[{'alg':'SHA-256','content':digest}]}
        components = [{'type':'library','name':d,'bom-ref':f'lib-{i}'} for i,d in enumerate(deps)]
        return dict(bomFormat='CycloneDX', specVersion='1.5', version=1,
                    metadata=dict(component=root), components=components,
                    dependencies=[dict(ref='root',dependsOn=[c['bom-ref'] for c in components])])
    packages = []
    relations = [dict(spdxElementId='SPDXRef-DOCUMENT',relationshipType='DESCRIBES',
                      relatedSpdxElement='SPDXRef-0')]
    for i, name in enumerate([target,*deps]):
        package = dict(name=name, SPDXID=f'SPDXRef-{i}', downloadLocation='NOASSERTION',
                       filesAnalyzed=False, licenseConcluded='NOASSERTION',
                       licenseDeclared='NOASSERTION', copyrightText='NOASSERTION')
        if i:
            relations.append(dict(spdxElementId='SPDXRef-0', relationshipType='DEPENDS_ON',
                                  relatedSpdxElement=package['SPDXID']))
        else:
            package['checksums'] = [dict(algorithm='SHA256',checksumValue=digest)]
        packages.append(package)
    created = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    identity = hashlib.sha256(json.dumps([digest,target,created]).encode()).hexdigest()
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name=target, documentNamespace='https://spdx.org/spdxdocs/cryptoscope-'+identity,
                creationInfo=dict(created=created, creators=['Tool: cryptoscope-0.5.0']),
                comment=note, packages=packages, relationships=relations)


def verify(target, manifest, signature, allowed, identity):
    raw = bounded(manifest, 65536)
    with tempfile.TemporaryDirectory() as folder:
        sig = Path(folder)/'signature'
        sig.write_bytes(bounded(signature, 65536))
        result = subprocess.run(['ssh-keygen','-Y','verify','-f',str(allowed.resolve()),
                                 '-I',identity,'-n','cryptoscope-build-v1','-s',str(sig)],
                                input=raw, capture_output=True, timeout=10)
    require(result.returncode == 0, 'signature or signer')
    obj = json.loads(raw, object_pairs_hook=unique)
    require(type(obj) is dict and set(obj)=={'sha256','source','builder'}, 'manifest')
    require(all(type(v) is str and v.strip() for v in obj.values()), 'manifest fields')
    require(obj['sha256']==inventory(target)['sha256'], 'artifact digest')
    return dict(signer=identity, manifest=obj, verified=True)
