# Artifact workflow

Run commands with python -m cryptoscope or install the project with pip in a virtual environment. Input binaries are read as data. Keep scans within authorized scope.

## Compare and export

```sh
python -m cryptoscope compare /bin/ls /bin/cat
python -m cryptoscope sbom /bin/ls --format spdx > ls.spdx.json
python -m cryptoscope sbom /bin/ls --format cyclonedx > ls.cdx.json
python -m cryptoscope graph /bin/ls /bin/cat --changed libc.so.6
```

Compare reports whole-file identity, size, architecture and dependency differences. It does not attribute byte differences to source changes. Unknown dependency sets remain null. The CycloneDX 1.5 and SPDX 2.3 JSON exports list direct ELF names only. They cannot supply resolved versions, licenses or transitive inventory. Formal schema validation remains pending. Graph joins supplied files by exact basename and propagates possible effects through cycles. It does not emulate the loader. Unknown nodes can interrupt propagation.

## Verify a signed build declaration

A trusted builder supplies a JSON manifest containing exactly three nonempty strings, sha256 (lowercase artifact digest), source (source identifier) and builder (builder identifier). Sign the exact manifest bytes in the OpenSSH namespace cryptoscope-build-v1. Configure a trusted allowed_signers file independently of the artifact supplier.

```sh
python -m cryptoscope provenance ./app build.json build.json.sig ./allowed_signers --identity ci
```

Requires ssh-keygen with SSH signature verification. A successful result binds the supplied artifact digest to statements signed by an allowed identity. Source and builder remain claims. This is a project-specific manifest, without SLSA or transparency-log verification. Invalid signatures or mismatched digests exit 2.

## Select measurements across profiles

```sh
python - <<'PY'
import json
from pathlib import Path
for name, result in json.loads(Path('validation/releases.json').read_text())['results'].items():
    Path(name + '.catalog.json').write_text(json.dumps(result['catalog']))
PY
python -m cryptoscope variants *.catalog.json
python -m cryptoscope variants *.catalog.json --failures 1
```

Use a directory with only the intended catalogs. Identical build labels across files denote the same release. File positions are zero-based profile IDs. Observations must be empty. This command minimizes component count regardless of the catalog costs. Exit 1 includes conflicting pairs when guaranteed identification is impossible. The second example intentionally exercises this outcome.
